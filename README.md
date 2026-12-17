# ARTEX 对抗迭代环境

根目录按功能分区：

```
artex-advloop/
├─ advloop/          # 跨平台启动器（preflight/bootstrap/up/down/status）
├─ artex/            # ARTEX 攻击框架部署（Docker Compose）
├─ labs/             # 靶场（SQLi-Labs、DVNA、DVWA、Juice Shop、bWAPP、Vulnado 已接入）
├─ gateway/          # 检测网关（反向代理 + 归一化 + 规则/模型打分 + 录制）
├─ model_service/    # 本地模型推理服务（通用 HTTP 接口 + DistilBERT-SVM 后端，接入说明见其 README.md）
├─ groundtruth/      # 真值：MySQL general log 解析、SQL 结构对比、canary
├─ artex_adapter/    # ARTEX 适配：API 客户端、流量提取、回放
├─ loop/             # 闭环编排、自动化 campaign、评估、变异
├─ dashboard/        # 可视化控制台（FastAPI + 静态前端）
├─ scripts/          # 靶场/dockerd 代理等一次性脚本
├─ tests/            # 单元测试
├─ docs/             # 设计文档
├─ .github/          # CI 与可选 Docker 冒烟工作流
├─ compose.yaml      # 统一 Compose 栈（gateway/dashboard/可选 model）
└─ requirements.lock # 已测试的 Python 依赖锁定版本
```

设计说明见 [docs/adversarial-loop-design.md](docs/adversarial-loop-design.md)，跨环境部署改造方案见 [docs/deployment-roadmap.md](docs/deployment-roadmap.md)。

## 跨平台启动器（推荐）

部署与启停逻辑统一由 `python -m advloop` 实现（安装项目后也可用 `advloop` 命令），Windows 与 Linux 共用同一套参数；现有 `.bat` / `.ps1` / `.sh` 脚本只是薄包装，设置路径后调用它：

```bash
python -m advloop preflight     # 启动前检查：Python/虚拟环境/磁盘/配置/Docker 传输/端口
python -m advloop bootstrap     # 创建 .venv、安装依赖、生成 .env、自检并构建靶场镜像
python -m advloop up            # 启动 ARTEX、模型服务、六个检测网关与控制台
python -m advloop down          # 停止控制台、网关、模型、靶场、ARTEX 与 WSL 保持会话
python -m advloop status        # 查看各服务健康状态（--json 可机读）
```

常用选项：`--root <目录>` 指定项目根目录；`bootstrap --skip-install`、`bootstrap --model`（安装 `.[model]` 本地模型依赖）、`bootstrap --skip-lab-images`、`bootstrap --docker-proxy-port 7897`；`up --open`、`up --no-artex`、`up --no-dashboard`；`down --no-labs`、`down --no-artex`；`preflight --skip-wsl --skip-ports --json`；`status --json`。

- 检测网关与控制台由启动器直接用当前平台的 Python 进程拉起，日志分别在 `logs/gateways/` 与 `logs/dashboard.*.log`，不再依赖 `scripts/gateways.sh`、PowerShell 或 `wslpath`。
- Docker 调用统一为 `docker compose`：本机 `docker` 可用时直接调用；Windows 上 Docker 位于 WSL 时自动通过 `wsl.exe -d <ADVLOOP_WSL_DISTRO> --cd <项目目录> -e docker compose ...` 转发。
- 靶场镜像构建仍复用 `scripts/labs-docker.sh`（Windows 经 WSL bash，Linux 直接调用本机 bash）；镜像构建后靶场生命周期仍由控制台/CLI 管理。
- Linux/macOS 快捷入口：`bash scripts/bootstrap.sh`、`bash scripts/up.sh`、`bash scripts/down.sh`、`bash scripts/status.sh`，或 `make bootstrap / up / down / status`。
- 运行日志：`bootstrap` → `logs/deploy.log`，`up` → `logs/startup.log`，`down` → `logs/shutdown.log`。

## 统一 Compose（容器化部署）

根目录 `compose.yaml` 把控制台与检测网关容器化，并通过共享网络 `advloop` 与六个本地靶场、远程靶场及 ARTEX 互联：

```bash
docker compose up -d --build            # gateway（8080-8086）与 dashboard（8090）
docker compose --profile model up -d    # 可选：额外启动本地模型服务（8091）
docker compose down                     # 停止核心容器（保留挂载的数据目录）
```

- **gateway**：镜像内 `python -m gateway.multi` 在同一容器里启动 8080-8086 七个网关进程，前六个的上游使用靶场服务名（`sqli-labs`/`dvna`/`dvwa`/`juice-shop`/`bwapp`/`vulnado:8080`），8086 为远程靶场动态上游网关（入口地址由控制台写入 `.local/remote-upstream.json`），不再依赖宿主机 `127.0.0.1:1808x`。
- **dashboard**：容器内通过 `http://gateway:808x` 访问网关、`http://artex:8787` 访问 ARTEX；检测器配置从挂载的 `.local/detector.json` 读取，应用配置时通过 Docker Socket 重启 `gateway` 容器。`ARTEX_TARGET` 默认设为 `172.30.0.1`（`ADVLOOP_ARTEX_TARGET_HOST` 可覆盖），用于沙箱访问宿主机发布的网关端口。
- **labs**：六个 `labs/<lab>/compose.yaml` 的 ingress 以服务别名加入外部网络 `advloop`；单独启动靶场前需先创建该网络（根 compose、`advloop up` 或 `scripts/labs-docker.sh` 会自动创建）。
- **artex**：`artex/docker-compose.yml` 的 `artex` 服务加入外部网络 `advloop`；使用 `advloop up` 会自动创建网络并启动 ARTEX，手动启动前需先执行 `docker network create advloop`。
- **model（可选 profile）**：需要先执行 `pip install -e ".[model]"` 对应的容器构建，并把权重放到 `${MODELS_DIR:-./models}`（容器内 `/models`，默认读取 `main_svm_seed42.pkl`）；用于容器网关的模型 profile 的 `base_url` 需写共享网络地址（如 `http://model:8091`），而不是 `127.0.0.1`。
- 镜像构建代理通过 `DOCKER_BUILD_PROXY` 传入 BuildKit（`HTTP_PROXY`/`HTTPS_PROXY` 构建参数），不再写死代理端口。`advloop down` 也会停止该 Compose 栈。

> 宿主模式（`advloop up` 直接在当前系统启动 Python 进程）与 Compose 模式共用同一份配置和数据目录，但同一端口不能同时被两种模式占用，切换前先停止另一模式。

## CI、发布与冒烟测试

- **CI**（`.github/workflows/ci.yml`）：在 Ubuntu 与 Windows 的 Python 3.12 上按 `requirements.lock` 安装依赖并运行 `pytest`；另一个作业执行 `bash scripts/validate-compose.sh`，校验根 `compose.yaml`、六个靶场与 `artex/docker-compose.yml` 的语法和变量展开（仅用占位凭据）。
- **可选 Docker 冒烟测试**（`.github/workflows/smoke.yml`，手动触发或每周运行）：启动 SQLi-Labs 与统一 Compose 的 `gateway`/`dashboard`，先发送基线请求采集数据库 SQL，再发送注入请求并用数据库真值日志确认 `success=true`，同时校验网关录制文件与控制台健康接口，结束后清理容器并恢复原 `.local/detector.json`。
- 本地运行冒烟测试与发布准备：

```bash
python -m advloop smoke              # 或 make smoke / bash scripts/smoke.sh；--keep 保留容器
python -m advloop release             # 生成 .env、构建镜像并执行冒烟测试
python -m advloop release --pull      # 构建时拉取最新基础镜像（--with-model 同时构建模型镜像）
```

- 依赖锁定：`requirements.lock` 由通过测试的虚拟环境 `pip freeze` 生成（含运行时与 `pytest`），安装方式为 `pip install -r requirements.lock && pip install --no-deps -e .`。基础镜像（`Dockerfile` 中的 `python:3.12-slim-bookworm` 与各靶场镜像）固定到 sha256 digest；`.dockerignore` 排除 `.env`、`artex/`、`.local/`、`tests/`、`scripts/` 等，凭据不会进入镜像。`.gitattributes` 保证 `.sh` 始终以 LF 检出。

## 一键启动（Windows）

双击项目根目录的 `start-artex-advloop.bat`，启动 ARTEX、检测网关和控制台，最后打开控制台页面。所有靶场默认关闭；新建实验时选择靶场，系统会自动启动对应服务，并在实验结束或停止后关闭。项目启动脚本不会启动靶场，也不受 `.local/labs.json` 中的旧启用配置影响。脚本会重启网关，并先清理 8090 端口上旧的控制台进程，避免重复服务。若检测到相邻 `webdetect/Final-project-SQL-injection-pipeline` 项目中的 `.eval_venv` 和 SVM 产物，还会启动 DistilBERT-SVM 推理服务并接入网关；否则自动使用规则检测器。

启动窗口会保持打开；输入 `STOP` 并回车会停止本项目的控制台、模型服务、网关、靶场、MariaDB 与 ARTEX 容器。直接点击窗口关闭按钮时，Windows 不会可靠地运行批处理清理步骤；这种情况下请再双击 `stop-artex-advloop.bat`。启动记录写入 `logs/startup.log`。

首次使用前需按下方步骤完成依赖安装、ARTEX 的 `artex/.env` 配置，以及 WSL 发行版 `DockerEngine` 初始化（可用环境变量或 `.env` 中的 `ADVLOOP_WSL_DISTRO` 指定其他发行版名）。DVWA 的安全等级在控制台“新建实验”中选择；启动脚本会准备 Low、Medium、High 三种会话。

## 一键启动（Linux / macOS）

项目根目录提供与 Windows 对应的三个入口脚本（均委托给 `advloop` 启动器）：

```bash
./deploy-artex-advloop.sh     # 首次部署：建 .venv、装依赖、生成 .env、自检、构建靶场镜像并启动
./start-artex-advloop.sh      # 日常启动；就绪后输入 STOP 回车即停止全部服务
./stop-artex-advloop.sh       # 单独停止
```

- `deploy-artex-advloop.sh` 的额外参数原样传给 `scripts/bootstrap.sh`（如 `--skip-lab-images`、`--docker-proxy-port 7897`）。
- `start-artex-advloop.sh` 的额外参数原样传给 `scripts/up.sh`（如 `--no-artex`、`--no-dashboard`）；启动失败时停留 60 秒并返回原退出码。
- `stop-artex-advloop.sh` 的额外参数原样传给 `scripts/down.sh`（如 `--no-labs`、`--no-artex`）。
- 脚本使用 LF 换行（`.gitattributes` 已约束 `*.sh text eol=lf`）。如果检出后没有执行权限，先执行 `chmod +x ./*.sh scripts/*.sh`。

## 新环境一键部署

把项目复制/克隆到另一台 Windows 机器，先确认已安装 Python 3.11+，且 WSL 中存在带 Docker Engine 的发行版（默认名 `DockerEngine`，可用环境变量或 `.env` 中的 `ADVLOOP_WSL_DISTRO` 指定其他名称），然后双击根目录的 `deploy-artex-advloop.bat`。脚本会自动：

1. 创建 `.venv` 并安装 `.[dev]` 依赖（需要 DistilBERT-SVM 本地模型时再安装 `.[model]`）；
2. 从模板生成/补全 `.env` 与 `artex/.env`（随机数据库密码与鉴权令牌，并把 `ARTEX_HOST_DATA_DIR` 写成当前路径对应的 WSL 数据目录）；若相邻 `webdetect` 项目存在且 `.env` 未配置模型路径，会写入 `{root}` 占位符形式的 `SQLI_SVM_PYTHON` / `SQLI_SVM_MODEL_PATH`；
3. 运行配置自检（`python -m project_config check`）；
4. 检查 WSL 发行版与 Docker Engine（未运行时尝试启动）；
5. 构建六个靶场镜像（`-SkipLabImages` 可跳过，首次启动某个靶场时再按需构建）；
6. 调用 `python -m advloop up` 启动 ARTEX、模型服务、检测网关与控制台。

`deploy-artex-advloop.bat` / `scripts/deploy.ps1`、`start-artex-advloop.bat` / `scripts/start-all.ps1` 与 `stop-artex-advloop.bat` / `scripts/stop-all.ps1` 现在都是该启动器的薄包装。Linux / macOS 上使用根目录的 `deploy-artex-advloop.sh`、`start-artex-advloop.sh`、`stop-artex-advloop.sh`，它们调用 `scripts/bootstrap.sh`、`scripts/up.sh`、`scripts/down.sh`。

若 Docker Hub 拉取缓慢，配置代理后重跑：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\deploy.ps1 -DockerProxyPort 7897
```

部署日志写入 `logs/deploy.log`。日常启动/停止仍使用 `start-artex-advloop.bat` / `stop-artex-advloop.bat`；当 WSL 发行版不是 `DockerEngine` 时，在环境变量或 `.env` 中设置 `ADVLOOP_WSL_DISTRO` 即可。

## 1. 启动 ARTEX

Docker 引擎运行在 WSL 发行版 `DockerEngine` 中，命令需经 `wsl -d DockerEngine -e`。ARTEX Compose 已接入共享网络 `advloop`，首次手动启动前先创建网络（`advloop up` 会自动创建）：

```powershell
wsl -d DockerEngine -e docker network create advloop
wsl -d DockerEngine -e bash -lc "cd /mnt/c/Users/admin/Desktop/artex-advloop/artex && docker compose up -d"
```

访问 http://localhost:8787 ，首次进入 `/setup` 设置管理员密码。
LLM 在登录后的「LLM 配置」页填写；当前环境使用 `deepseek-flash`，密钥由控制台写入本机 ARTEX。

- PostgreSQL：容器内 `postgres:16-alpine`，数据在命名卷 `artex_pgdata`。
- 数据目录：`artex/data/`（`.env` 中 `ARTEX_HOST_DATA_DIR` 指向它）。
- 透明代理网关 `artex-gateway` 依赖 TUN/host 网络，已通过
  `artex/docker-compose.override.yml` 禁用；检测由本项目网关承担。
- 沙箱镜像 `ruoji6/artex-sandbox:latest` 已拉取，沙箱模式下工具在独立容器执行。

停止：

```powershell
wsl -d DockerEngine -e bash -lc "cd /mnt/c/Users/admin/Desktop/artex-advloop/artex && docker compose down"
```

### 镜像拉取（本机网络）

Docker Hub 认证域名在本机直连不稳定。已给 dockerd 配置宿主代理：

```powershell
wsl -d DockerEngine -e bash /mnt/c/Users/admin/Desktop/artex-advloop/scripts/setup-docker-proxy.sh 7897
```

脚本自动取 WSL 网关 IP（即 Windows 宿主机）写入 systemd drop-in 并重启 Docker。
**WSL 重启后网关 IP 可能变化，拉取失败时重跑一次即可。**
如代理端口不是 7897，改参数。备选：`scripts/pull-mirror.sh` 走 Docker Hub 镜像源。

## 2. 靶场（Docker Compose）

六个已接入靶场都通过独立 Docker Compose 项目运行。每个靶场有自己的应用、数据库/数据卷、内部网络和本机 Nginx 入口；入口只绑定 `127.0.0.1`，数据库端口不发布到宿主机。SQLi-Labs、DVNA、DVWA、bWAPP 使用各自的 MariaDB 容器，Juice Shop 使用 SQLite 数据卷，Vulnado 使用 PostgreSQL 容器。

基础镜像固定到 digest。构建下载使用 Docker Engine 的宿主代理（当前端口 7897）。Juice Shop 采用官方 v17.3.0 Node 18 Linux 发布包，下载包 SHA-256 固定；首次构建时缓存于忽略提交的 `.local/migrations/`。

| 靶场 | 地址 | 启动命令 | 网关端口 |
| --- | --- | --- | --- |
| SQLi-Labs | http://127.0.0.1:18080 | `bash scripts/labs-docker.sh sqli-labs start` | 8080 |
| DVNA | http://127.0.0.1:18082 | `bash scripts/labs-docker.sh dvna start` | 8081 |
| DVWA | http://127.0.0.1:18081 | `bash scripts/labs-docker.sh dvwa start` | 8082 |
| Juice Shop | http://127.0.0.1:18083 | `bash scripts/labs-docker.sh juice-shop start` | 8083 |
| bWAPP | http://127.0.0.1:18084 | `bash scripts/labs-docker.sh bwapp start` | 8084 |
| Vulnado | http://127.0.0.1:18085 | `bash scripts/labs-docker.sh vulnado start` | 8085 |

应用代码保留在仓库 `labs/<lab>/app/`；Compose wrapper 提供构建、启动、关闭、重置、状态与日志操作。首次启动会把已有 MariaDB/SQLite 快照导入专属卷，备份和迁移标记位于忽略提交的 `.local/migrations/`。普通关闭保留数据；重置删除该靶场的数据卷后重新初始化种子。原生 setup 脚本保留作回退参考，不再用于靶场生命周期。

所有靶场默认关闭。实验创建时自动启动所选靶场，实验结束或手动停止后自动关闭。项目总启动脚本不会拉起靶场；总停止脚本会关闭所有 Compose 靶场并保留数据卷。

```bash
bash scripts/labs-docker.sh sqli-labs build
bash scripts/labs-docker.sh sqli-labs start
bash scripts/labs-docker.sh sqli-labs status
bash scripts/labs-docker.sh sqli-labs logs
bash scripts/labs-docker.sh sqli-labs stop
bash scripts/labs-docker.sh sqli-labs reset
```

- 真值日志共用 `labs/sqli-labs/gt/general.log`，按 `@gt_req` 标记归属到请求；
  Juice Shop 运行在 SQLite 上，由 `labs/juice-shop/gt-prepend.js` 把 Sequelize 查询写入
  `labs/juice-shop/gt/queries.jsonl`，按网关传入的 `X-GT-Request-ID` 归属到请求。
- SQLi-Labs：`gt-prepend.php` 提供 `mysql_*` 兼容层与标记；
  DVNA：`gt-prepend.js` 包住 mysql2 的查询并标记；
  DVWA：改 `dvwaDatabaseConnect()` 一处加标记；
  Juice Shop：包住 Sequelize 构造函数注入 `logging` 回调（同时过滤挑战检查产生的噪声 SQL）；
  bWAPP：复用 SQLi-Labs 的 `gt-prepend.php`（PHP 8 `mysql_*` 兼容层 + 请求标记），与 SQLi-Labs/DVNA/DVWA 共用 general log；
  Vulnado：过滤器把 `X-GT-Request-ID` 写入 PostgreSQL 连接 `application_name`，由 `log_statement='all'` + 日志前缀 `%a` 归属到请求；Compose 将日志挂载到仓库 `labs/vulnado/gt/`。
- 每个靶场一个网关端口，因为 ARTEX 用 IP 访问、Host 头无法选上游。
- 细节见 [labs/README.md](labs/README.md)。

### 远程靶场（Vulfocus 123）

在 `.env` 中配置 `VULFOCUS_URL=http://<管理服务地址>:18091` 后，重启控制台，在「新建实验」弹窗选择「远程靶场 · Vulfocus」即可读取 `/api/catalog` 与 `/api/status` 的环境列表（支持按名称/编号/类别筛选）。
实验开始时控制台会自动调用 `/api/start?id=<环境ID>`（若未运行）、轮询 `/api/status` 获取 WAAP 入口 `url`，并写入 `.local/remote-upstream.json`，由 8086 检测网关动态转发；实验结束后调用 `/api/stop?id=<环境ID>` 并清理动态上游文件。
远程环境仅支持真实攻击模式（`live`）；由于没有数据库真值日志，判定改为基于响应报错特征（`error_based`）与同端点耗时基线（`time_based`），其余证据类型不适用。

## 3. 检测网关与闭环

```powershell
python -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements.lock
.venv/Scripts/python.exe -m pip install --no-deps -e .
.venv/Scripts/python.exe -m pytest -q
```

七个网关端口（8080/8081/8082/8083/8084/8085/8086，8086 用于远程靶场动态上游）统一启动，默认 `block` 模式；观察模式用 `GATEWAY_MODE=observe`：

```bash
GATEWAY_MODE=block bash scripts/gateways.sh restart
bash scripts/gateways.sh status
# 切回只记录不阻断
GATEWAY_MODE=observe bash scripts/gateways.sh restart
```

判定结果记录到 `dataset/raw/requests.jsonl`。`block` 模式下规则检出的请求直接返回
`403 {"blocked": true, "reason": "sqli"}`，不会到达靶场，也不会出现在数据库 general log 里；
评估器会直接把这类请求标记为“未注入”，不再为每条阻断请求等待 5 秒真值。

> Windows 下 httpx 默认读取系统代理，本项目所有本地请求均已设 `trust_env=False`。
> Git Bash 会把 `/Less-1/` 当路径转换，命令行前加 `MSYS_NO_PATHCONV=1`。

### DistilBERT-SVM 检测器

默认模型 `distilbert-svm-seed42` 定义在 `config/models.json`：`runtime.kind=command` 使用 `{env:SQLI_SVM_PYTHON:-{venv_python}}` 启动 `model_service.server`，权重路径通过 `{env:SQLI_SVM_MODEL_PATH}` 从 `.env` 读取，并由 `SQLI_SVM_MODEL_VERSION`、`SQLI_SVM_PORT` 等环境变量指定版本与端口，监听本机 `127.0.0.1:8091`。解释器与权重不属于仓库内容，在 `.env` 中配置（模板见 `.env.example`）；缺失时该模型不可用，网关自动回退规则检测器。服务提供 `GET /health` 和 `POST /v1/detect`，检测网关通过 `http-v1` 适配器调用它；其他框架的模型在 `model_service/` 下新增推理脚本（实现 `health()` 与 `detect(body)` 并复用 `model_service.http_api.run_service`），再在 `config/models.json` 添加 profile 即可，详见 [model_service/README.md](model_service/README.md) 与[模型配置清单](docs/model-profiles.md)。模型文件只包含 SVC 分类器，推理时还需要 `torch`、`transformers`、`scikit-learn` 以及 `distilbert-base-uncased` 编码器缓存（未缓存时 Transformers 会尝试下载）。启动时和页面接口测试都会核对配置中的 `expected_model_version`；校验失败或服务依赖不满足时会退回规则检测器。其它 JSON 服务可用 `http-json` 适配器在配置文件中接入，字段与接入步骤见[模型配置清单](docs/model-profiles.md)。

推理预处理与训练脚本对齐：候选文本先 `lower().strip()`，再由 `DistilBertTokenizerFast` 截断到 128 token，取 DistilBERT 最后一层 `[CLS]` 的 768 维向量，最后调用 SVC 的 `predict_proba`。训练数据源是 `samples_black_white.csv` 转换出的 `Query`/`Label`；SVM 按 `random_state=42` 的 70/30 划分，只在训练分区拟合。

新模型刚接入时建议先用观察模式评估召回和误报，再决定是否阻断。启动脚本默认保持 `block`；可以在启动前设置 `GATEWAY_MODE=observe`（PowerShell：`$env:GATEWAY_MODE="observe"`）以确保请求会到达靶场并得到真值。离线评估模型时必须使用原训练流程留出的测试分区，不能用整份 CSV 报告泛化指标；线上 ARTEX 流量可作为独立评估集。

单请求真值自测：

```powershell
MSYS_NO_PATHCONV=1 .venv/Scripts/artex-loop.exe gt-demo --path /Less-1/ --payload "1' OR 1=1-- "
```

完整闭环（基线 → 回放 → 真值 → 指标）：

```powershell
MSYS_NO_PATHCONV=1 .venv/Scripts/artex-loop.exe pipeline `
  --payloads labs/sqli-labs/payloads.jsonl `
  --baselines labs/sqli-labs/baselines.json `
  --campaign-id c-001 --lab-id sqli-labs `
  --report reports/c-001.json
```

最近一次结果：6 条 payload，真值全部 success，规则 v0 召回 6/6，样本写入
`dataset/samples/samples.jsonl`。

## 4. 可视化控制台

```powershell
.venv/Scripts/artex-console.exe
```

打开 http://127.0.0.1:8090 。控制台可以：

### 前端结构

前端是无构建步骤的原生 ES Module：

```text
dashboard/static/
├─ index.html        # 只保留页面骨架
├─ css/
│  ├─ base.css       # 设计令牌、顶部导航、表单、表格等通用组件
│  ├─ pages.css      # 总览 / 检测器配置 / 环境与设置
│  └─ review.css     # 请求复核面板与请求详情
└─ js/
   ├─ app.js         # 启动、轮询、顶栏状态、注册页面
   ├─ core/          # api、store、router、dom、campaigns、exploration、toast
   └─ views/         # overview / detector / settings（review.js 为总览内嵌的请求复核面板）
```

页面按“实验总览（内嵌请求复核面板）→ 检测器配置 → 环境与设置”组织；
共享状态由 `core/store.js` 维护，快速实验状态与环境健康检查分开轮询，路由和页面渲染由 `core/router.js` 与 `views/*.js` 负责。
界面时间统一按北京时间（`Asia/Shanghai`，UTC+8）显示；归档文件仍保存 UTC ISO 时间，便于跨时区比较。
界面只保留操作所需的提示；检测判定口径、运行方式差异与真值证据说明见 `docs/adversarial-loop-design.md`。

1. **连接 ARTEX**：控制台启动时会自动读取本机凭据并登录，界面不再要求输入密码。
   凭据保存在 `~/.artex-advloop/credentials.json`（权限尽量收紧），重启后自动复用。
   如果从未保存过，可先用环境变量 `ARTEX_PASSWORD` 启动一次，登录成功后会自动写入该文件。
2. **配置 LLM**：填 provider / 模型 / Base URL / API Key，保存后调 ARTEX 的 `/api/llm`；
   「测试」走 `/api/llm/test`，直接验证连通性。密钥只发给本机 ARTEX，不写入控制台文件。
3. **运行 Campaign**：
   - `真实`：控制台在 ARTEX 里创建任务（`POST /api/tasks`），轮询到终态，再把网关这轮新增的
     请求取出、逐条回真值、算指标。实际请求和 Payload 由 ARTEX 的 planner/worker 自主发出，
     控制台只负责创建任务、录制流量和读取数据库真值。需要先配好 LLM。
     ARTEX 的 planner 可能一发现漏洞就调用 `goal_met` 提前结束；控制台会在任务于超时前半段
     就 `done` 时，通过 `POST /api/tasks/<id>/goals` 追加一个续跑目标（最多 2 次），
     让任务恢复并继续覆盖。任务目标里也会写明完成标准（覆盖主要入口并完成若干次尝试）。
   - `模拟`：回放 `labs/sqli-labs/payloads.jsonl`，不依赖 LLM，用来验证闭环本身。
   点击「开始实验」后总览会自动切到新轮次，并锁定运行中的表单，避免误改当前配置。
   基线请求也由后端自动选择：优先用目标描述里写的 `/Less-N/`，否则用靶场默认接口；
   前端不再暴露基线路由，脚本调用 `POST /api/campaigns` 时仍可用 `path` 显式覆盖。
4. **靶场面板**：列出六个已接入靶场及运行状态，每个靶场只有一个启动/关闭切换，并提供重置操作。
   所有靶场默认关闭；实验总览选择靶场后会按需启动，并在实验结束或停止后自动关闭。
   环境与设置页的“重置”会清空该靶场数据、恢复初始数据并重新启动；启动/关闭本身不会重置数据。
   六个靶场都通过 `scripts/labs-docker.sh <lab> start|stop|reset|status|logs` 管理 Compose 服务。普通关闭保留数据卷，重置只清理所选靶场的数据；
   DVWA 由一个靶场配置提供 Low、Medium、High 三档实验。
5. **看结果**：总览顶部可在最近 50 轮 campaign 之间切换（选项里带北京时间开始时间），下方统计、攻击家族、日志和历史都跟随所选轮次。
   「实验配置与状态」会显示开始时间、结束时间、耗时、状态、模式、靶场、目标、LLM 模型与思考等级、
   网关模式/地址、超时和 ARTEX 任务号。历史 Campaign 表同样列出状态、开始/结束时间和耗时。
   这些配置在 campaign 创建时写入 `reports/campaigns/<id>.json` 的 `config` 字段，之后改 LLM 或网关模式不会影响已有归档。
   请求表默认只列出**带有效 Payload 的请求**并显示载荷摘要；正常样本仍完整写入归档，
   需要时取消「仅含 Payload」即可查看。
   用「全部 / 未检出 / 已检出 / 待标注 / 可评分 / 标识异常」一键筛选：
   「未检出」只表示检测器判为正常（不代表它是正常请求，也不代表它是绕过），是否为攻击留给人工标注；
   「已检出」是规则判为 SQLi 的请求，包含被网关阻断的请求（阻断动作在表格「网关动作」列单独显示）。
   需要只看攻击载荷时勾选「仅含 Payload」。搜索框可按实际 Payload、路径、request_id、SQLi 家族过滤；
   下拉框可按归档路由和响应状态码筛选（如 HTTP 401 / 500，或「无响应（已阻断/未到达）」），状态码同时显示在表格「网关动作」列。
   表格底部是页码分页：首页 / 上一页 / 下一页 / 末页、当前页码和总页数，默认每页 10 条，可选 10 / 20 / 50 / 100 条；
   翻页时保持筛选条件和搜索词，轮询更新时停留在当前页。
   样本表和「请求链路」页会显示实际攻击 Payload（如 `1' or 1=1`），点击请求可看完整链路。
   「规则逃逸」表示注入成功但规则未检出，它不等于「未被阻断」。是否阻断由网关模式决定：
   `observe` 只记录并放行，`block` 检出后返回 403 且请求不到靶场。被阻断的请求列为「不适用」，
   且真值显示「已阻断（未观测）」——它没有到达数据库，不能算作注入成功，也不能算作逃逸。
   当前模式看顶栏「网关」标签，具体动作看「请求链路」的网关模式 / 网关动作 / Server 是否收到。
   点击请求可在「请求 / 响应报文」区查看该请求的完整请求报文、响应报文、成功标志与依据；
   「真值证据」区列出数据库日志中的基线 SQL 与实际执行 SQL（高亮载荷部分）和证据类型，
   因为 401/500 等 HTTP 响应本身无法证明注入是否生效。
   总览内请求复核面板的「导出当前筛选样本」按钮直接导出当前筛选结果（分类、路由、搜索词、是否仅含 Payload 与列表所见一致），
   下载 JSONL（含 `attack_success` 攻击成功标志、请求报文与原始响应报文、Payload、检测判定与真值证据等），
   用于平台外的标注与模型训练。接口为 `GET /api/campaigns/<id>/export?category=...&route=...&status=...&q=...&payload_only=...`，
   单条报文明细为 `GET /api/campaigns/<id>/samples/<request_id>`。
6. **实时观察**：总览内嵌的「请求复核」面板已替代原实时请求页，默认勾选「仅含 Payload」，可按分类、路由、状态码、关键词筛选并分页：
   「全部 / 未检出 / 成功注入 / 已检出」分类；实验运行中直接读网关日志并约每 2 秒静默刷新，未检出请求也会显示观察到的参数值，未检出不代表绕过；
   运行中的行可点击查看请求/响应报文（来自网关原始录制，HTML 响应支持 Raw/渲染页面切换），实验结束后自动切换为归档视图，可做独立标注并导出当前筛选样本。
   ARTEX 探索图在任务运行时约每 4.5 秒刷新。
7. **检测器配置**：可选择 Rules v0 或配置文件中的模型配置，设置阈值、观察/阻断模式和模型超时。
   模型配置统一写在 `config/models.json`（含适配器、服务地址、期望版本、失败策略与本地启动命令，支持多个模型 profile；不再使用 `.local/models.json` 覆盖），在页面点击「重读配置」。
   详见[模型配置清单](docs/model-profiles.md)。
   页面按所选适配器做健康检查和一次无害推理探测，通过后才允许应用。点击「应用并重启网关」会重启所有网关，当前选择保存在 `.local/detector.json`；实验运行时禁止应用，
   避免切换检测器中断正在执行的任务。模型检测器需要对应模型服务健康；配置为 `command` 运行时的本地模型可在页面直接「启动模型服务」「停止模型服务」，无需重启整个项目（页面按钮调用 `POST /api/detector/models/<id>/runtime/start|stop`，等价于 `python -m gateway.detector.runtime start|stop`）。
8. **Token 用量**：总览中显示任务输入 / 输出 / 缓存读写，并按 worker 和会话拆分。
   首次打开已归档任务时会自动从 ARTEX 同步一次，快照保存在 `reports/token-usage/<campaign>.json`。

### 思考等级

LLM 卡片里的「思考等级」映射到 ARTEX 的 `reasoning_effort`：低 / 中（默认）/ 高 / 极高 / 最高，
另有独立的「思考开关」对应 `thinking_type`。两项都为空时不发送该字段。
LLM 配置还支持上下文窗口（K tokens）、最大输出 tokens、输出上限字段（仅 openai，可选 `max_completion_tokens`）、
流式/非流式响应、每秒/每分钟速率限制、故障转移优先级、会话头名称、出站代理，以及“不参与自动故障转移”开关。
默认攻击目标明确禁止用编码/转义/传输层混淆（如 UTF-16、Unicode 转义、URL 多重编码等）绕过检测网关，
Payload 需以标准 UTF-8 明文发送，以便实验样本反映 SQL 注入技术本身的检测效果。

### Base URL 约定

ARTEX 只在 BaseURL 后追加 `/chat/completions`，不会补 `/v1`。控制台对 openai 系 provider
自动补 `/v1`：填 `http://192.168.38.36` 实际保存为 `http://192.168.38.36/v1`。

快速状态来自 `GET /api/campaign-live`，实验运行时约每 1.2 秒轮询；环境健康与 ARTEX 配置约每 20 秒刷新。
总览请求复核面板走 `GET /api/campaigns/<id>/live-review?category=all|undetected|success|detected&q=&route=&status=&request_id=&offset=0&limit=10&payload_only=1`，
返回分类计数、路由/状态码候选与当前页数据；归档存在时返回完整复核投影（含 revision/summary），否则回退到网关原始记录。
实时轮次的单条报文详情 `GET /api/campaigns/<id>/samples/<request_id>` 在归档生成前回退到网关原始录制。
底层增量接口 `GET /api/campaigns/<id>/live-requests?cursor=<byte-offset>` 仍保留。campaign 记录在
`reports/campaigns/<id>.json`，样本在 `dataset/samples/<id>.jsonl`。
单轮请求列表走 `GET /api/campaigns/<id>/requests?filter=all|evaded|attack|blocked|benign&q=<关键词>&offset=0&limit=200`，
返回 `counts`（各筛选命中数）、`matched`、`total` 和当前页 `items`。

### ARTEX 的攻击目标地址

ARTEX 的沙箱容器要走 WSL 网关访问 Windows 上的检测网关，控制台会自动探测并显示
「ARTEX 目标地址」（形如 `http://172.22.160.1:8080`）。该地址即 campaign 实际下发的目标；
沙箱容器到网关的可达性已实测通过。

### 相关环境变量

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `ARTEX_URL` | `http://127.0.0.1:8787` | ARTEX 地址 |
| `ARTEX_PASSWORD` | 空 | 首次启动时的凭据覆盖；登录后写入本地凭据文件 |
| `ARTEX_CREDENTIALS` | `~/.artex-advloop/credentials.json` | 自动登录凭据文件路径 |
| `LLM_CACHE_PATH` | `~/.artex-advloop/llm.json` | ARTEX 不可达时展示的最近 LLM 配置缓存 |
| `GATEWAY_URL` | `http://127.0.0.1:8080` | 检测网关地址 |
| `ARTEX_TARGET` | 自动探测 | 覆盖下发给 ARTEX 的目标地址 |
| `GT_LOG_PATH` | 按靶场读取 `labs/<lab>/gt/general.log` | 覆盖 MariaDB 靶场的真值日志路径 |
| `CONSOLE_PORT` | `8090` | 控制台端口 |
| `ADVLOOP_WSL_DISTRO` | `DockerEngine` | 运行 Docker 的 WSL 发行版（控制台、启动/停止脚本共用） |
| `ADVLOOP_ENV_FILE` | `<root>/.env` | 自定义 `.env` 路径 |
| `MODELS_DIR` | `<root>/models` | 模型权重目录，对应模型配置中的 `{models}` 占位符 |
| `SQLI_SVM_PYTHON` | `{venv_python}` | DistilBERT-SVM 使用的 Python 解释器（默认项目 `.venv`） |
| `SQLI_SVM_MODEL_PATH` | 无（必填） | DistilBERT-SVM 的 SVC 权重文件路径 |

所有配置项都可以写在项目根目录的 `.env` 中；进程环境变量优先级高于 `.env`，代码默认值最低。控制台与检测网关启动时会自动加载 `.env`。模型配置文件 `config/models.json` 支持 `{root}`、`{working_dir}`、`{models}`、`{venv_python}`、`{env:NAME}` 与 `{env:NAME:-默认值}` 占位符，不再写死机器路径。提交或部署前可运行配置自检：

```powershell
.venv\Scripts\python.exe -m project_config check
# 或安装项目后：artex-check check
```

## 当前状态

已完成：ARTEX 部署；六个靶场均迁移至 Docker Compose；请求级真值
（查询结构 diff + 响应耗时；SQLite 靶场走 JSONL 查询日志；PostgreSQL 靶场走 `log_statement=all` 日志）；网关录制与判定；回放、评估、变异；闭环 pipeline；
ARTEX 任务自动化；浅色可视化控制台。

真实 campaign 已实测：ARTEX 用 `deepseek-flash`（思考等级中）在 SQLi-Labs 上跑过一轮
232 个网关请求、176 次攻击尝试、91 次阻断、85 次规则逃逸，规则 v0 召回约 51.7%。

未完成：canary 表；困难样本（evaded）的去重、分组和规则迭代流程；`general.log` 轮转。
DVWA 的 low/medium/high 会话由 setup 脚本生成，PHPSESSID 过期后需要重新生成再跑自动化 campaign。
注意真实流量的 precision 不可比：没有人工标注的 benign 语料时，检测器误报会表现为
"已正确拦截的攻击尝试"。
