# 跨环境部署改造路线

本文记录让 `artex-advloop` 在 Windows（WSL / Docker Desktop）、Linux 服务器和 CI 中用同一套方式部署的改造方案，按收益与成本排序。

实施状态：

- 第一阶段（配置与平台假设收口）：**已完成**（2026-12-17）
- 第二阶段（跨平台启动器）：**已完成**（2026-12-17）
- 第三阶段（统一 Compose 与网络）：**已完成**（2026-12-17）
- 第四阶段（CI/CD 与可重复性）：**已完成**（2026-12-17）

## 现状限制

1. **启动与编排绑定 Windows + WSL**：启动逻辑分散在 `.bat`、PowerShell、Bash 脚本和直调 `wsl.exe` 的 Python 代码里。
2. **配置来源分散且有硬编码**：`.env`、`artex/.env`、`config/models.json`、`.local/detector.json`、代码默认值混用；多个地方的 WSL 发行版环境变量名不一致。
3. **外部资产不在仓库内**：模型权重和独立虚拟环境位于仓库外，实验数据、凭据、报告均被 `.gitignore` 忽略。
4. **核心服务没有统一容器编排**：控制台、检测网关、ARTEX、模型服务运行在宿主机，靶场各自独立 Compose，服务间靠固定端口和 WSL 宿主机 IP 通信。

---

## 目标形态：一个 `docker compose` 管全部服务

把控制台、检测网关、ARTEX、可选模型和靶场统一成一套 Compose 项目，用 profile 控制可选组件：

```bash
docker compose up -d                    # 控制台 + 网关 + ARTEX + PostgreSQL
docker compose --profile labs up -d     # 按需启动靶场（或继续使用单个 lab profile）
docker compose --profile model up -d    # 可选模型服务
```

目标拓扑：

```text
dashboard (:8090)
   │
gateway (:8080-8085)
   ├─ 通过 Docker 网络访问 labs：http://sqli-labs / http://dvwa ...
   └─ 写入 dataset/raw/requests.jsonl
artex + postgres + docker-socket-proxy
   └─ ARTEX 沙箱访问 gateway：显式配置目标地址，不猜测 WSL 宿主机 IP
labs（每个靶场一个 compose 文件，加入同一网络）
model（可选 profile，:8091）
```

关键约定：

- **服务间通信走服务名**：网关访问靶场使用 `http://sqli-labs:80`、`http://dvwa:80` 等 Compose 服务名，而不是 `127.0.0.1:18080`，保证 Windows、Linux、CI 一致。
- **ARTEX 不再依赖 `wsl.exe ip route`**：优先让 ARTEX 与网关处于同一 Docker 网络、直接使用服务名；必须访问宿主机时使用 Compose 的 `host.docker.internal` 加 `extra_hosts: host-gateway`，并通过明确的环境变量传入目标地址。
- **靶场入口端口 `18080-18085` 仅用于浏览器访问**，服务间调用不进宿主机端口。
- **数据目录可配置**：`dataset/`、`reports/`、`labs/**/gt/`、`artex/data/` 统一挂载到可配置的 `ADVLOOP_DATA_DIR`，不再依赖 `/mnt/c` 或固定相对目录。
- **健康检查与启动顺序**：所有服务配置 `healthcheck`，启动顺序用 `depends_on.condition`；数据库种子、会话刷新做成一次性 init 容器。

---

## 第一阶段：配置与平台假设收口（已完成）

成本最低、收益最大，换机器时最先解决问题。

1. **统一配置入口**
   - 新增 `project_config.py`：解析并加载 `.env`（`ADVLOOP_ENV_FILE` 可改路径，进程环境变量优先）、提供 `wsl_distro()`、`models_dir()`、`venv_python()` 统一路径解析。
   - 控制台、检测网关、模型运行时在启动或解析配置时调用 `load_dotenv`，`.env` 真正生效。
   - `config/models.json`：模型 profile 路径改用占位符，不再写死仓库外路径。
   - `.local/`：检测器选择、PID 等运行期状态。
   - 配置自检命令：`python -m project_config check`（安装后为 `artex-check check`），支持 `--json`、`--skip-wsl`、`--skip-ports`；`deploy.ps1` 部署时也会运行。检查 `.env`、模型配置与运行时路径、目录可写性、WSL/Docker 与端口占用。

2. **消除 WSL / Windows 硬编码**
   - 唯一配置项为 `ADVLOOP_WSL_DISTRO`（默认 `DockerEngine`，可写入 `.env`）。
   - `dashboard/server.py` 的 `_wsl_host_ip()` 改用 `WSL_DISTRO`，不再硬编码发行版名。
   - `dashboard/labs.py` 删除 `WSL_DISTRO` 环境变量，改由 `project_config.wsl_distro()` 动态读取。
   - `scripts/deploy.ps1`、`scripts/start-all.ps1`、`scripts/stop-all.ps1` 与三个 `.bat` 统一按“参数 > 环境变量 `ADVLOOP_WSL_DISTRO` > `.env` > `DockerEngine`”解析，停止批处理不再写死发行版。
   - 控制台自动探测 ARTEX 目标地址的覆盖变量统一为 `ARTEX_TARGET`（原 `GATEWAY_ARTEX_TARGET` 已移除）。

3. **模型配置去机器绝对路径**
   - 模型运行时占位符新增 `{models}`（`MODELS_DIR`，默认 `<root>/models`）、`{venv_python}`（跨平台 `.venv` 解释器）、`{env:NAME}` / `{env:NAME:-默认值}`。
   - `config/models.json` 的默认 profile 改为 `{env:SQLI_SVM_PYTHON:-{venv_python}}` 与 `{env:SQLI_SVM_MODEL_PATH}`，解释器与权重路径写入本机 `.env`（`.env.example` 有说明，`deploy.ps1` 检测到相邻 `webdetect` 项目时自动补全）。
   - `pyproject.toml` 新增可选 extra `model = ["numpy", "scikit-learn", "torch", "transformers"]`，基础安装不引入推理依赖。
   - 权重缺失或配置不完整时，配置自检给出警告，模型运行时不可用，网关继续回退规则检测器。

后续阶段仍可将模型服务也纳入 Compose，并通过 volume 挂载权重。

---

## 第二阶段：跨平台启动器（已完成）

把分散在 PowerShell / BAT / Bash 的逻辑收拢为 Python 包 `advloop`（Python 已是项目依赖）：

```bash
python -m advloop preflight     # 检查 Python、虚拟环境、磁盘、配置、Docker 传输与端口
python -m advloop bootstrap     # 创建 .venv、安装依赖、生成 .env、自检、构建镜像
python -m advloop up            # 启动 ARTEX、模型服务、六个检测网关与控制台
python -m advloop down          # 停止控制台、网关、模型、靶场、ARTEX 与 WSL 保持会话
python -m advloop status        # 汇总各服务健康状态（--json 可机读）
```

实现说明：

- 新增 `advloop/` 包：`cli.py` 参数解析与日志、`process.py` 跨平台端口/进程/WSL 保持会话、`docker.py` Docker 传输封装、`services.py` 启停与状态、`bootstrap.py` 部署准备。
- 路径使用 `pathlib`，通过 `project_config.venv_python()` 自动区分 `.venv/Scripts/python.exe` 与 `.venv/bin/python`。
- Docker 调用统一为 `docker compose`：优先使用本机 `docker`（Linux / Docker Desktop）；Windows 上 Docker 位于 WSL 时通过 `DockerRunner` 用 `wsl.exe -d <distro> --cd <项目目录> -e docker compose ...` 转发，业务代码不再散落调用 `wsl.exe`、PowerShell 或 `wslpath`。
- 检测网关与控制台由启动器直接以后台 Python 进程启动（停止前按端口与命令行标记校验归属），不再依赖 `scripts/gateways.sh`；控制台的「应用检测器配置」也改为调用 `advloop.services.restart_gateways()`。
- 靶场镜像构建与停止仍复用 `scripts/labs-docker.sh` / 各靶场 Compose 文件；`dashboard/labs.py` 在 Linux 上直接调用本机 bash，不再强制经过 WSL。
- 现有 `.bat` / `.ps1` 保留为薄包装，只设置路径/参数并调用启动器；新增 `scripts/bootstrap.sh`、`up.sh`、`down.sh`、`status.sh` 与 `Makefile` 供 Linux/macOS 使用。
- 日志：`bootstrap` → `logs/deploy.log`，`up` → `logs/startup.log`，`down` → `logs/shutdown.log`。

---

## 第三阶段：统一 Compose 与网络（已完成）

- **根 `compose.yaml`**：定义 `gateway`（8080-8085）、`dashboard`（8090）以及 `profile: model` 的可选模型服务（8091），共享网络 `advloop` 固定命名。`Dockerfile` 为控制台/网关通用镜像，支持通过 `INSTALL_MODEL=true` 构建模型镜像；`.dockerignore` 排除虚拟环境、数据目录与靶场源码。
- **单容器六网关**：新增 `gateway/ports.py` 统一维护宿主模式与 Compose 模式（服务名上游）的网关定义；新增 `gateway/multi.py` 在单个 Compose 服务内启动并监控 8080-8085 六个 uvicorn 子进程，日志直接输出到容器 stdout/stderr。
- **共享网络接入**：
  - 六个靶场 `labs/*/compose.yaml` 的 ingress 加入外部网络 `advloop`，并设置与网关定义一致的别名（`sqli-labs`、`dvna`、`dvwa`、`juice-shop`、`bwapp`、`vulnado`）；
  - `artex/docker-compose.yml` 的 `artex` 服务加入 `advloop`，容器化控制台可通过 `http://artex:8787` 访问；
  - `advloop up`、`scripts/labs-docker.sh` 会自动确保网络存在；根 compose 声明拥有该网络。
- **控制台容器化适配**：`dashboard` 容器通过 `GATEWAY_URL*` 指向 `http://gateway:808x`；`ARTEX_TARGET` 使用显式的 `ADVLOOP_ARTEX_TARGET_HOST`（默认 `172.30.0.1`），不再猜测 WSL 宿主机 IP；应用检测器配置时通过挂载的 Docker Socket 重启 `gateway` 容器（`advloop.docker.restart_compose_service`）。
- **数据与日志**：仓库数据目录（`config`、`.local`、`dataset`、`reports`、`logs`、`labs`、`groundtruth`）直接挂载到容器；数据库端口仍未发布到宿主机，只在靶场内部网络可达；模型缓存使用命名卷 `model_cache`。
- **构建代理**：根 compose 与靶场 compose 都通过 `DOCKER_BUILD_PROXY` 传入 `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` 构建参数；文档改为说明环境变量，代理端口不再写死在代码中。
- **验证**：8 个 Compose 文件均通过 `docker compose config`；实际构建 `artex-advloop:local` 镜像并启动 `gateway`/`dashboard` 容器，健康检查通过；启动 SQLi-Labs 后，容器化网关经 `http://sqli-labs:8080` 成功代理到靶场（HTTP 200）；`advloop down` 可一并停止统一 Compose 栈。

---

## 第四阶段：CI/CD 与可重复性（已完成）

- **最小 CI 流水线**（`.github/workflows/ci.yml`）：
  - `test` 作业在 `ubuntu-latest` 与 `windows-latest`（Python 3.12）上按 `requirements.lock` 安装依赖并运行 `pytest`；
  - `compose-config` 作业执行 `scripts/validate-compose.sh`，逐个校验根 `compose.yaml`、六个 `labs/*/compose.yaml` 与 `artex/docker-compose.yml`（仅使用占位凭据，不读取真实 `.env`）。
- **可选 Docker 冒烟测试**（`.github/workflows/smoke.yml`，`workflow_dispatch` + 每周计划）：
  - 新增 `advloop smoke`（`advloop/release.py`）：临时写入 `rules/observe` 检测器设置（结束后恢复原 `.local/detector.json`），启动 SQLi-Labs 与统一 Compose 的 `gateway`/`dashboard`，发送正常请求采集基线 SQL，再发送注入请求并用 `groundtruth` 读取数据库真值日志确认 `success=true`，同时校验网关录制文件与控制台健康接口，最后停止容器；
  - Windows 上通过 WSL 调用 `scripts/labs-docker.sh`，Linux/CI 直接调用本机 bash。
- **发布脚本**：新增 `advloop release`（`--pull` 构建时拉取最新基础镜像、`--with-model` 同时构建模型镜像、`--skip-smoke` 跳过冒烟），依次生成 `.env`/`artex/.env`、构建镜像并运行冒烟测试；配套 `scripts/release.sh`、`scripts/smoke.sh` 与 `Makefile` 目标 `smoke`/`release`/`validate-compose`。
- **依赖与镜像锁定**：新增 `requirements.lock`（由通过测试的虚拟环境 `pip freeze` 生成，包含运行时与 `pytest` 的精确版本）；`Dockerfile` 基础镜像固定为 `python:3.12-slim-bookworm@sha256:44cf1793...`，先按锁定文件安装依赖再以 `--no-deps` 安装本项目；靶场与数据库镜像保持原有 sha256 digest 固定。
- **凭据与构建上下文**：`.dockerignore` 排除 `.env`、`artex/`、`labs/`、`.local/`、`dataset/`、`reports/`、`logs/`、`tests/`、`scripts/` 等；`.env` 与 `artex/.env` 由运行时生成或宿主机挂载注入，不进入镜像与仓库；新增 `.gitattributes` 保证 `.sh` 以 LF 检出。
- **验证**：`pytest` 209 passed（新增 `tests/test_reproducibility.py` 覆盖锁定文件、Dockerfile/忽略规则、CI 工作流与 smoke/release 流程）；`scripts/validate-compose.sh` 校验全部 8 个 Compose 文件通过；实际执行 `python -m advloop smoke` 成功：SQLi-Labs 基线 SQL 为 `SELECT * FROM users WHERE id='1' LIMIT 0,1`，注入请求 HTTP 200，真值判定 `evidence=['query_struct_diff']`，网关与控制台健康检查通过并完成清理。

---

## 最小可行方案

如果当前仅需“换一台 Windows + WSL 机器方便部署”，只做三件事：

1. 统一 WSL 发行版配置，去掉所有硬编码 `DockerEngine`。
2. `deploy.ps1` 中本机路径改为相对路径或环境变量；模型配置缺失时自动使用规则检测器。
3. 为 `.env`、模型权重、实验数据提供显式迁移或备份脚本，并用一条命令完成 `git clone → deploy → 配置 LLM`。

---

## 优先级

| 顺序 | 内容 | 解决的问题 |
| --- | --- | --- |
| 1 | 统一配置、去硬编码、配置自检 | 换机后因发行版名、模型路径、本地数据缺失而失败 |
| 2 | 核心服务纳入 Compose，服务名通信 | 跨平台与网络假设（`127.0.0.1`、WSL 宿主机 IP） |
| 3 | 跨平台 Python 启动器 | 替换 PowerShell / WSL 启动逻辑 |
| 4 | 模型打包、CI 冒烟测试、镜像发布 | 可重复部署与回归验证 |

最终目标：Windows（WSL 或 Docker Desktop）、Linux 服务器和 CI 均通过同一套 `docker compose` 与配置完成部署，不依赖特定 WSL 发行版名称或宿主机路径。
