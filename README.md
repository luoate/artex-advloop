# ARTEX AdvLoop

[![CI](https://github.com/luoate/artex-advloop/actions/workflows/ci.yml/badge.svg)](https://github.com/luoate/artex-advloop/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Docker Compose](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](https://docs.docker.com/compose/)

面向 SQL 注入检测的闭环对抗实验平台：把 **ARTEX 攻击智能体、检测网关、可控靶场、请求级真值和控制台** 串成一个可复现的实验闭环，用于评估、对比和迭代 SQLi 检测器。

ARTEX 在受控靶场上自主发起 SQL 注入尝试，检测网关实时检测并记录流量，靶场提供数据库日志等观测证据，控制台完成实验管理、请求复核、人工标注、样本导出与检测器评估。

## 目录

- [核心功能](#核心功能)
- [系统架构](#系统架构)
- [端口与靶场](#端口与靶场)
- [环境要求](#环境要求)
- [快速开始](#快速开始)
- [使用流程](#使用流程)
- [靶场管理](#靶场管理)
- [检测网关与模型接入](#检测网关与模型接入)
- [配置说明](#配置说明)
- [数据与产物](#数据与产物)
- [测试与 CI](#测试与-ci)
- [项目结构](#项目结构)
- [设计文档](#设计文档)
- [使用边界与安全](#使用边界与安全)

## 核心功能

| 能力 | 说明 |
| --- | --- |
| 实时对抗实验 | 控制台在 ARTEX 中创建任务；ARTEX 使用 LLM 自主规划并发送 SQL 注入请求，网关录制流量，结束后自动回填真值并计算指标。 |
| 模拟回放实验 | 直接回放各靶场预置的 `payloads.jsonl`，不依赖 LLM，用于快速验证闭环、基线和评估流程。 |
| 检测网关 | 8080–8089、8091 十个独立网关，按靶场隔离上游（8086 为远程动态上游）；支持规则检测器（Rules v0）和模型检测器，支持 `observe`（只记录）与 `block`（检出后返回 403）。 |
| 请求级真值 | 网关以 `X-GT-Request-ID` 标记请求。真值模块结合靶场观测和控制器采集的基线给出自动判定（端点基线只来自控制器良性探针，不从攻击流量懒采集）。SQLi 当前采用口径 A：请求输入进入并改变实际执行 SQL 的结构即成功，general log 不校验语句是否报错执行；`ground_truth` 提供 `success` / `fail` / `uncertain` 三态 `status`，`details` 记录按实际成功证据生成的 `success_basis`、`baseline_status`、`uncertain` 等字段；`uncertain` 占比按攻击相关请求统计，缺基线请求单独计数，`uncertain_rate` 超过 2% 或攻击请求缺基线时给出告警。检测器评估使用独立请求标签。 |
| 十个本地靶场 | SQLi-Labs、DVNA、DVWA、Juice Shop、bWAPP、Vulnado、NodeGoat、Flask SSTI、WebGoat、Django.nV 全部使用 Docker Compose 独立运行；入口绑定 `127.0.0.1`，数据库端口不暴露。 |
| 远程靶场 | 接入 Vulfocus 管理服务，按需启停远程环境，经 8086 网关动态转发；暂无数据库日志时使用响应报错和耗时特征判定。 |
| 可视化控制台 | 实验总览、实时请求复核、请求/响应报文、真值证据、攻击链路图、历史实验、Token 用量、检测器配置、靶场启停与重置。 |
| 复核与数据集 | 按分类、路由、状态码、关键词筛选请求；支持人工标注、导出当前筛选样本为 JSONL；支持冻结数据集版本、登记外部预测运行并对比两次运行。 |
| 模型服务接入 | 模型配置统一写在 `config/models.json`；支持多个 HTTP 检测服务（可部署在其他机器），控制台直接填写服务地址、测试连通性并在不重启网关的情况下热切换。 |
| 跨平台部署 | Python 启动器 `python -m advloop` 统一 Windows（WSL + Docker Engine）与 Linux/macOS；另提供根目录统一 Compose 部署。 |

## 系统架构

```mermaid
flowchart LR
    A["ARTEX 攻击框架<br/>:8787"] -->|"攻击流量"| G["检测网关<br/>:8080-8089 / :8091"]
    G -->|"放行 / 阻断"| L["靶场入口<br/>:18080-18090"]
    L --> DB[("靶场数据库<br/>真值日志")]
    G --> R["网关录制<br/>dataset/raw/requests.jsonl"]
    DB --> T["真值判定<br/>groundtruth/"]
    R --> T
    T --> D["控制台<br/>:8090"]
    D -->|"创建实验 / 检测器配置"| A
    D -->|"启停与健康检查"| L
    M["模型服务<br/>:8091（可选）"] --> G
    X["远程靶场<br/>Vulfocus"] -->|"经 8086 动态转发"| G
```

一次实验的基本流程：

1. 在控制台选择靶场（含 DVWA/bWAPP 难度）、运行模式（`live` / `simulated`）和超时时间，启动实验。
2. 后端按需启动所选靶场，采集基线请求，然后由 ARTEX 或本地回放器经检测网关发起请求。
3. 网关为每个请求生成 `request_id`，完成检测、决定放行或阻断、记录请求与响应，并把 `X-GT-Request-ID` 传给靶场。
4. 靶场数据库/应用日志留下 SQL 证据，真值模块按请求 ID 提取并与基线比较，得到 `success` 和证据类型。
5. 实验结束后生成归档与指标；控制台可复核样本、标注、导出、冻结数据集并对比检测器版本。

## 端口与靶场

### 服务端口

| 服务 | 默认地址 | 说明 |
| --- | --- | --- |
| ARTEX | `http://127.0.0.1:8787` | 攻击框架，首次访问需在 `/setup` 设置管理员密码 |
| 检测网关 | `http://127.0.0.1:8080`–`8089`、`8091` | 8080–8085、8087–8089、8091 对应十个本地靶场，8086 为远程靶场动态上游（8090 为控制台端口） |
| 控制台 | `http://127.0.0.1:8090` | FastAPI + 静态前端；`.env` 设置 `CONSOLE_HOST=0.0.0.0` 后可通过局域网访问 |
| 本地模型服务 | `http://127.0.0.1:8091` | 可选，仅在使用本地模型检测器时启动 |
| 靶场入口 | `http://127.0.0.1:18080`–`18090` | 只绑定本机回环（18089/18090 为 NodeGoat/SSTI），供浏览器或网关访问 |

控制台默认只监听本机回环。需要从局域网访问时，在 `.env` 中设置 `CONSOLE_HOST=0.0.0.0`（`.env.example` 默认已开启），重启控制台或统一 Compose 栈后通过 `http://<本机局域网IP>:8090` 访问；Docker Compose 的宿主端口绑定同样读取该变量。Windows 还需在防火墙中放行 8090/TCP 入站。检测网关（8080–8089、8091）与 ARTEX（8787）本身监听所有网卡；控制台、网关和 ARTEX 没有统一的访问隔离，请仅在可信局域网中开放。

### 本地靶场

| 靶场 | 本地入口 | 网关端口 | 技术栈与真值方式 |
| --- | --- | --- | --- |
| SQLi-Labs | `http://127.0.0.1:18080` | 8080 | PHP + MariaDB；general log + `@gt_req`，覆盖全部 69 个 `Less-*` 课程 |
| DVNA | `http://127.0.0.1:18082` | 8081 | Node.js + MariaDB；general log + `@gt_req`，原生 SQL 拼接入口 |
| DVWA | `http://127.0.0.1:18081` | 8082 | PHP + MariaDB；支持 low / medium / high 三档，覆盖 SQLi 与 SQLi Blind |
| Juice Shop | `http://127.0.0.1:18083` | 8083 | Node.js + SQLite；Sequelize 查询写入 JSONL，按请求 ID 归属 |
| bWAPP | `http://127.0.0.1:18084` | 8084 | PHP + MariaDB；覆盖 `sqli_1`–`sqli_17` 多种输入方式与三档难度 |
| Vulnado | `http://127.0.0.1:18085` | 8085 | Java + PostgreSQL；`log_statement=all` 与应用名标记 |
| NodeGoat | `http://127.0.0.1:18089` | 8087 | Node.js + MongoDB；`gt-prepend.js` 按请求 ID 记录查询 JSONL，覆盖 NoSQL 注入 |
| Flask SSTI | `http://127.0.0.1:18090` | 8088 | Python Flask + Jinja2；响应同时出现模板算术结果与唯一标记 |
| WebGoat | `http://127.0.0.1:18091` | 8089 | Java 11 + Spring Boot + HSQLDB；SQL 注入课程与 JSONL 真值日志 |
| Django.nV | `http://127.0.0.1:18092` | 8091 | Python Django + SQLite；搜索 SQL 注入与 JSONL 真值日志 |

所有靶场默认关闭。新建实验时控制台会自动启动所选靶场，实验结束或停止后自动关闭；普通关闭保留数据卷，重置会清空该靶场数据并重新初始化种子。各靶场的入口覆盖范围、真值埋点细节见 [labs/README.md](labs/README.md)。

## 环境要求

- Python **3.11+**（CI 在 Python 3.12 上验证）
- Docker Engine 与 Docker Compose v2
- Windows 额外需要 WSL2 发行版运行 Docker（默认发行版名 `DockerEngine`，可通过 `.env` 中的 `ADVLOOP_WSL_DISTRO` 修改）
- 至少一个 LLM 配置（仅 `live` 真实攻击模式需要；`simulated` 模拟回放不需要）

端口 `8090`、`8787`、`8080–8089`、`8091`、`18080–18092` 在首次启动前应空闲；检测服务端口（默认 `8091`）由独立部署的服务使用。

## 快速开始

### Windows 一键部署

确认已安装 Python 3.11+ 和带 Docker Engine 的 WSL2 发行版后，在项目根目录执行：

```bat
deploy-artex-advloop.bat
```

脚本会自动完成：创建 `.venv` 并安装依赖、生成根目录 `.env` 与 `artex/.env`、运行配置自检、构建十个靶场镜像，并启动 ARTEX、检测网关和控制台。

部署和日常启停：

```bat
start-artex-advloop.bat    :: 日常启动并打开控制台；输入 STOP 回车停止全部服务
stop-artex-advloop.bat     :: 单独停止全部服务
```

如果 Docker Hub 拉取缓慢，可指定宿主代理端口后重新部署：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\deploy.ps1 -DockerProxyPort 7897
```

部署日志位于 `logs/deploy.log`，启动与停止日志位于 `logs/startup.log`、`logs/shutdown.log`。

### Linux / macOS 一键部署

```bash
./deploy-artex-advloop.sh    # 首次部署：准备环境、生成 .env、构建靶场镜像并启动
./start-artex-advloop.sh     # 日常启动；就绪后输入 STOP 回车即停止
./stop-artex-advloop.sh      # 单独停止
```

如检出后脚本没有执行权限，先执行 `chmod +x ./*.sh scripts/*.sh`。脚本是 `scripts/bootstrap.sh`、`scripts/up.sh`、`scripts/down.sh` 的薄包装，额外参数会原样传给对应启动器子命令。

### 使用跨平台启动器

部署与启停逻辑统一由 `python -m advloop` 实现，Windows 与 Linux/macOS 共用同一套参数：

```bash
python -m advloop preflight                       # 启动前检查：Python / 虚拟环境 / 配置 / Docker / 端口
python -m advloop bootstrap                       # 创建 .venv、安装依赖、生成 .env、自检并构建靶场镜像
python -m advloop up --open                       # 启动 ARTEX、网关、控制台，并在就绪后打开浏览器
python -m advloop status                          # 查看各服务健康状态（--json 可机读）
python -m advloop down                            # 停止控制台、网关、模型、靶场与 ARTEX
```

常用选项：

- `bootstrap --skip-install`：跳过依赖安装；`--skip-lab-images`：跳过十个靶场镜像构建；`--docker-proxy-port 7897`：配置 Docker 拉取代理。
- `up --no-artex`：不启动 ARTEX Compose；`up --no-dashboard`：不启动控制台。
- `down --no-artex` / `down --no-labs`：停止时保留 ARTEX 或靶场容器。
- `preflight --skip-wsl --skip-ports --json`：跳过对应检查或以 JSON 输出。
- `--root <目录>`：指定项目根目录（默认当前仓库根目录）。

Linux / macOS 也可以使用 `make` 快捷目标：`make preflight`、`make bootstrap`、`make up`、`make down`、`make status`、`make test`、`make config-check`、`make validate-compose`、`make smoke`、`make release`。

### 手动安装（开发）

```bash
python -m venv .venv
# Windows: .venv\Scripts\python.exe
# Linux/macOS: .venv/bin/python
.venv/bin/python -m pip install -r requirements.lock
.venv/bin/python -m pip install --no-deps -e .
.venv/bin/python -m pytest -q
```

`requirements.lock` 是通过测试的依赖锁定版本；也可以直接执行 `pip install -e ".[dev]"` 进行可编辑安装。

### 统一 Compose 部署

根目录 `compose.yaml` 把检测网关与控制台容器化，并通过共享网络 `advloop` 与十个本地靶场、远程靶场及 ARTEX 互联：

```bash
docker compose up -d --build                # gateway（8080-8089、8091）与 dashboard（8090）
docker compose down                         # 停止容器，保留挂载的数据目录
```

- **gateway**：容器内运行 `python -m gateway.multi`，在 8080–8089、8091 启动十个网关进程；本地靶场上游使用共享网络中的靶场 ingress 服务名，8086 为远程靶场动态上游网关。
- **dashboard**：容器内通过 `http://gateway:808x` 访问网关、通过 `http://artex:8787` 访问 ARTEX；检测器配置写入挂载的 `.local/detector.json` 与 `config/models.json`，网关自动热加载。
- **labs / artex**：十个靶场的 ingress 与 `artex/docker-compose.yml` 的 ARTEX 服务都以 external 方式加入 `advloop` 网络。根 `compose.yaml` 或 `advloop up` 会自动创建该网络；单独启动靶场前可先执行 `docker network create advloop`。
- Docker 构建代理通过 `DOCKER_BUILD_PROXY` 传入 BuildKit，不写死本机代理地址。

> 宿主模式（`advloop up` 直接运行 Python 进程）与 Compose 模式共用同一份配置和数据目录，但端口不能同时被两种模式占用，切换前先停止另一模式。

## 使用流程

### 1. 完成 ARTEX 初始化与登录

1. 首次访问 `http://127.0.0.1:8787`，进入 `/setup` 设置 ARTEX 管理员密码。
2. 控制台会自动使用本机凭据登录 ARTEX。凭据文件位于 `~/.artex-advloop/credentials.json`；也可以在首次启动前通过环境变量 `ARTEX_PASSWORD` 提供密码，登录成功后由控制台保存。如未自动连接，在控制台“环境与设置 → ARTEX 连接”重新连接。

### 2. 配置 LLM

在控制台“环境与设置 → LLM 配置”填写 provider、模型名、Base URL 与 API Key，保存后可点击“测试连接”验证可用性。API Key 只发送给本机 ARTEX，不写入控制台的配置缓存文件。

- Base URL 约定：ARTEX 只会在 Base URL 后追加 `/chat/completions`，不会自动补 `/v1`；控制台对 OpenAI 系 provider 会自动补 `/v1`。
- 支持配置思考等级（`reasoning_effort`）、思考开关（`thinking_type`）、上下文窗口、最大输出、流式响应、速率限制、故障转移和出站代理等。
- `live` 模式必须配置 LLM；`simulated` 模式不依赖 LLM。

### 3. 创建并观察实验

在“实验总览”点击“新建实验”，选择：

- **靶场**：十个本地靶场之一，或“远程靶场 · Vulfocus”列表中的环境；
- **难度**：DVWA / bWAPP 可选 low / medium / high；
- **模式**：`真实`（ARTEX + LLM）或 `模拟`（回放预置载荷）；
- **最长运行时间**：整数分钟，无上限；填 `0` 或负数表示不限时（一直运行），以及可选的实验目标描述。

启动后，页面会自动切换到新轮次。运行期间可查看实时请求复核面板、探索链路图、ARTEX 运行日志和 Token 用量；实验运行中会锁定表单并禁止修改检测器配置，避免中断当前任务。

### 4. 复核、标注与评估

- **请求复核**：按“全部 / 未检出 / 成功注入 / 已检出”筛选，按路由、状态码和关键词查询；默认只显示带有效 Payload 的请求，可随时取消。
- **请求详情**：查看完整请求报文、响应报文、网关动作、真值结论与数据库日志证据；HTML 响应支持原文/渲染页面切换。
- **人工标注**：对样本进行独立标注；归档后改为读取归档视图。
- **导出**：将当前筛选条件下的样本导出为 JSONL，包含请求/响应报文、Payload、检测结果与真值证据。
- **数据集与对比**：通过冻结接口将已标注实验锁定为数据集版本，登记外部模型或检测器在该版本上的预测运行并比较指标与逐行差异（API 支持，详见设计文档）。

## 靶场管理

十个靶场统一通过 `scripts/labs-docker.sh` 管理，结构一致：

```bash
bash scripts/labs-docker.sh <lab> build
bash scripts/labs-docker.sh <lab> start
bash scripts/labs-docker.sh <lab> status
bash scripts/labs-docker.sh <lab> logs
bash scripts/labs-docker.sh <lab> stop
bash scripts/labs-docker.sh <lab> reset
```

`<lab>` 取值为 `sqli-labs`、`dvna`、`dvwa`、`juice-shop`、`bwapp`、`vulnado`。

- **默认状态**：所有靶场默认关闭，项目总启动脚本不会拉起靶场。
- **按需启停**：实验创建时自动启动所选靶场，实验结束或手动停止后自动关闭。
- **数据保留**：`stop` 只停止容器并保留数据卷；`reset` 删除该靶场数据卷、重新初始化种子并启动。
- **镜像构建**：`labs-docker.sh` 按源码指纹复用已有镜像，源码变化时才重新构建；构建指纹与 Juice Shop release 包缓存在 `.local/migrations/`。
- **会话刷新**：DVNA、DVWA、bWAPP 启动时会自动生成或刷新登录会话文件，供基线与回放请求复用。

在控制台“环境与设置 → 靶场运行与重置”中也可以手动启动、关闭或重置每个已接入靶场；候选靶场只作展示，不能启动。

### 远程靶场（Vulfocus）

在 `.env` 中配置 Vulfocus 管理端地址并重启控制台（掩码端 18090 不支持 `mode=direct`）：

```dotenv
VULFOCUS_URL=http://<管理服务地址>:18091
```

“新建实验”弹窗会出现“远程靶场 · Vulfocus”来源，可读取并筛选远程环境。当前只开放 SQLi 远程靶场：目录中 `category` 命中 `SQL注入`/`sqli` 且 `kind=http` 的条目才会标记为可运行，其他类别在接入对应适配器前不会出现在可选列表里。实验开始时控制台按适配器调用 `/api/start` 启动环境（默认 `mode=direct&general_log=1`），等待入口地址就绪并把地址写入 `.local/remote-upstream.json` 供 8086 网关动态转发；实验结束后自动停止远程环境并清理动态上游。

- 启动模式可由 `VULFOCUS_REMOTE_MODE=direct|waap` 覆盖，默认 `direct`（绕过平台 WAAP，由本项目的 8086 检测网关转发）；`VULFOCUS_GENERAL_LOG=0` 可关闭 general log 请求。
- 开启 general log 时，实验开始前会调用 `/api/db_log/clear` 归零窗口，运行中通过 `/api/db_log` 拉取 SQL，并结合请求时间窗（含 HTTP Date 时钟偏移校正）归属到请求，提供 `query_struct_diff`/`side_effect` 等 SQL 级真值证据；远端动态上游在网关侧串行转发并记录 `forward_started_at`，重叠时间窗内的事件不再猜测归属，而是标记 `uncertain`。若数据库不支持 general log 或拉取失败，则自动退化为响应报错特征（`error_based`）与同端点耗时基线（`time_based`）。
- 远程靶场仅支持 `live` 模式。
- 扩展其他攻击类型：在 [dashboard/remote_labs.py](dashboard/remote_labs.py) 注册 `RemoteAttackAdapter`（声明 `categories` 匹配规则、`goal_template`、`start_mode`/`general_log` 与 `provider_builder` 真值提供器工厂）。`/api/state` 与 `/api/remote-labs` 会暴露已启用适配器的 `attack_types` 及每个目录条目的 `attack_types`，前端按所选攻击类型过滤远程环境；`VULFOCUS_ATTACK_TYPES` 可用于在已注册适配器之间收窄启用范围。

## 检测网关与模型接入

### 网关模式

- `observe`：只记录请求与检测结果，全部放行；适合新模型上线前的召回与误报评估。
- `block`（默认）：检测器判定为 SQLi 的请求由网关直接返回 `403 {"blocked": true, "reason": "sqli"}`，不会到达靶场；其余请求继续转发。

判定结果和请求元数据写入 `dataset/raw/requests.jsonl`。被阻断的请求不会出现在靶场数据库日志中，评估时按“未注入 / 不适用”处理。

### 检测器配置

检测服务独立于本项目部署和启停（可以运行在本机或其他机器），本项目只负责在控制台填写 HTTP 服务地址、测试可用性并切换检测服务。

在控制台“检测器配置”页可以：

- 选择检测器（Rules v0 或已登记的 HTTP 检测服务）；
- 直接填写并保存多个 HTTP 服务地址（`http://host:port`），每个服务自动生成唯一 ID；
- 对选中的服务执行“测试选中服务”（健康检查 + 一次无害推理探测）；
- 设置阈值与 `observe`/`block` 模式；
- 点击“应用配置”切换检测服务或调整策略：配置写入 `.local/detector.json`，8080–8086 网关自动热加载，**不重启网关进程**，运行中的实验也不会中断。

检测器相关的配置分两层：

- **检测服务清单**：唯一来源是 [config/models.json](config/models.json)，记录每个 HTTP 服务的地址、超时、期望版本与失败策略。
- **检测器设置**：`.local/detector.json`，只记录当前网关使用哪个检测器、阈值、动作模式和模型 ID，由检测器配置页写入。

### 检测器模型接入流程

接入一个新的检测器模型分为四步：**实现统一 HTTP 接口 → 登记模型 profile → 准备依赖与自检 → 启动测试并应用**。所有检测服务使用同一套协议（`advloop-detect-v1`），网关负责阈值判定、版本校验和失败降级；**不需要在 advloop 项目中新增任何后端模块或适配器**，服务也不限定语言和框架。

#### 1. 实现统一 HTTP 接口（`advloop-detect-v1`）

检测服务独立运行（本机或远程机器均可），只需固定实现两个接口，请求与响应均为 UTF-8 JSON。

**健康检查：`GET /health`**

```json
{
  "protocol_version": 1,
  "ready": true,
  "service_name": "sqli-method-1",
  "model_version": "sqli-method-1-v1",
  "metadata": {
    "framework": "sklearn",
    "description": "TF-IDF + 线性模型"
  }
}
```

- `protocol_version` 必须为 `1`，`ready` 必须为 `true`。
- `model_version` 必填，用于核对配置中的 `expected_model_version`。
- `service_name` 与 `metadata` 可选，仅用于控制台展示。

**推理检测：`POST /v1/detect`**

请求：

```json
{
  "protocol_version": 1,
  "request_id": "r-xxxx",
  "method": "GET",
  "path": "/Less-1/",
  "candidates": [
    {
      "location": "query",
      "name": "id",
      "raw": "1' OR 1=1-- ",
      "decoded": "1' OR 1=1-- ",
      "skeleton": "1 OR 1=1-- "
    }
  ],
  "options": { "return_features": true }
}
```

响应：

```json
{
  "protocol_version": 1,
  "request_id": "r-xxxx",
  "model_version": "sqli-method-1-v1",
  "score": 0.93,
  "hits": ["union_select"],
  "evidence": { "matched": ["union", "select"] },
  "latency_ms": 12.4
}
```

约定与注意点：

- 请求字段固定：`protocol_version`、`request_id`、`method`、`path`、`candidates`（每项包含 `location`、`name`、`raw`、`decoded`、`skeleton`）、`options`。
- 响应中 `score` 必须是 `0~1` 的有限数字，`model_version` 必须是非空字符串，`protocol_version` 必须为 `1`；`hits` 为字符串数组、`evidence` 为 JSON 对象，均可省略。
- 服务只返回原始 `score`，**不返回判定标签、也不做阈值判断**；阈值由网关按检测器配置统一执行。`request_id` 原样回传便于日志关联。
- 非 200 或非法响应由网关记为对应错误阶段，并按 `on_error` 策略降级。
- 错误响应建议统一为 `{"error": {"code": "invalid_request", "message": "..."}}`。
- 配套的 DistilBERT-SVM 参考服务脚本见 [webdetect 仓库说明文档](docs/model-profiles.md#参考模型服务distilbert-svm)。

#### 2. 在 `config/models.json` 登记模型 profile

将新模型加入 `profiles` 数组（顶层保留 `schema_version: 1` 与可选的 `default_profile`）：

```json
{
  "schema_version": 1,
  "default_profile": "my-model-v1",
  "profiles": [
    {
      "id": "my-model-v1",
      "name": "My Model",
      "description": "自定义 SQLi 检测模型",
      "base_url": "http://192.168.1.10:8101",
      "timeout_s": 3.0,
      "expected_model_version": "my-model-v1",
      "on_error": "allow"
    }
  ]
}
```

公共字段：

| 字段 | 说明 |
| --- | --- |
| `id` | 唯一模型标识，归档、网关健康状态和 `.local/detector.json` 都引用它 |
| `name` / `description` | 控制台显示名称与说明 |
| `base_url` | 模型服务根地址（不带 `/health`、`/v1/detect` 等路径）；同一端口不能被两个 profile 使用 |
| `timeout_s` | 单次推理超时，范围 0.1–60 秒 |
| `expected_model_version` | 要求服务报告的版本；留空表示不核对版本 |
| `on_error` | 模型调用失败时的降级策略：`allow`（默认，判为 benign 并记录 `model_error` 证据）或 `block`（判为 sqli） |

服务独立运行说明：

- 每个服务对应一个独立的 HTTP 地址与端口；`base_url` 可以指向本机或局域网/远程主机，同一地址不能被两个 profile 使用。
- `expected_model_version` 必须与服务的 `health()` / `detect()` 返回的 `model_version` 完全一致；留空表示不核对版本。
- 控制台填入服务地址即可，无需填写启动命令；服务不可用时可在控制台“测试选中服务”查看失败阶段与原因（见下方排查表）。

#### 3. 启动服务并执行配置自检

1. 在运行模型的机器/环境中准备依赖并独立启动 HTTP 检测服务（例如 `webdetect/Final-project-SQL-injection-pipeline/advloop_detect_service.py`，参数通过命令行传入，不读取 `.env`）。
2. 运行配置自检，检查 `config/models.json` 的结构与唯一性：

```bash
python -m project_config check
# 或安装项目后：artex-check check
```

#### 4. 启动服务、测试并切换到网关

先在外部独立启动 HTTP 检测服务（例如 `python advloop_detect_service.py --port 8091`，或使用 systemd / Docker / 其他机器上的服务进程），确认服务可访问。

控制台操作顺序（“检测器配置”页）：

1. 在“新增 HTTP 服务”中填写服务地址（如 `http://192.168.1.10:8101`），名称可留空；点击“添加”。
2. 在“当前服务”下拉框选择目标服务；需要修改地址或名称时直接编辑后点击“保存服务”。服务地址写入 `config/models.json`，网关自动热加载。
3. 点击“测试选中服务”：控制台按统一协议执行 `GET /health` 和一次无害的 `POST /v1/detect` 探测，校验协议版本、响应格式、分数范围和 `expected_model_version`，并显示延迟与服务返回信息。
4. 设置判定阈值、动作模式和模型调用超时；**新模型建议先将动作模式设为 `observe`**，确认召回与误报后再切换 `block`。
5. 点击“应用配置”。配置写入 `.local/detector.json`，8080–8086 网关即时热加载新检测器，不重启网关进程，实验运行中也可切换。

说明：

- 检测服务的启动、停止与进程管理完全独立于本项目，控制台只做地址填写、连通性/推理测试与热切换；`advloop up` / `advloop down` 不会启停模型服务，也不会停止外部服务。
- 服务暂时不可用时，网关按 profile 的 `on_error` 策略降级（默认放行并记录 `model_error` 证据）；恢复后无需重启网关即可继续使用。
- 网关以 0.25 秒间隔检测 `config/models.json` 与 `.local/detector.json` 的变化，每个请求处理前也会同步一次配置，保证切换无感生效。

**接入常见报错排查：**

| 探测阶段 `stage` | 常见原因 | 处理方式 |
| --- | --- | --- |
| `connection` | 服务未启动、端口不匹配、地址写错或网络不通 | 确认 `base_url` 与监听端口一致，本机服务先检查进程和日志 |
| `health` | `/health` 非 200、返回非 JSON 或 `ready` 不为真 | 按统一协议修正健康接口 |
| `protocol` | `protocol_version` 缺失或不为 `1` | 按 `advloop-detect-v1` 返回 `protocol_version: 1` |
| `inference` | `/v1/detect` 返回非 200 或响应不是 JSON | 检查服务日志，确认服务能处理探测请求 |
| `contract` | `score` 不在 0–1 或缺失 `model_version` 等字段 | 按协议返回合法字段 |
| `version` | 配置的 `expected_model_version` 与服务报告版本不一致 | 对齐版本号，或留空 `expected_model_version` 跳过核对 |

完整的模型配置字段与协议说明见 [docs/model-profiles.md](docs/model-profiles.md)。

### 默认本地模型（可选）

仓库默认 profile 为 `distilbert-svm-seed42`（DistilBERT `[CLS]` 向量 + SVM 分类器），指向 `http://127.0.0.1:8091`。推理脚本位于相邻项目 `webdetect/Final-project-SQL-injection-pipeline/advloop_detect_service.py`，使用该项目的 `.eval_venv` 独立启动（不读取 `.env` 环境变量）：

```bash
# 在 webdetect/Final-project-SQL-injection-pipeline 目录下
.eval_venv/Scripts/python.exe advloop_detect_service.py \
  --host 127.0.0.1 --port 8091 \
  --model-version distilbert-svm-samples-black-white-seed42-v1
```

脚本默认加载 `release_assets_retrained/svm/main_svm_seed42.pkl`，其他权重、端口、编码器与线程数通过命令行参数指定。首次运行需要 `distilbert-base-uncased` 编码器缓存（可能联网下载）。服务未启动时，可在控制台“测试选中服务”查看原因；网关按 `on_error` 策略降级。

### 命令行闭环工具

安装项目后可使用 `artex-loop` 命令行工具：

```bash
artex-loop --help

# 单请求真值自测（需先启动对应靶场与网关）
artex-loop gt-demo --path /Less-1/ --payload "1' OR 1=1-- "

# 采集基线、回放 payload、回填真值并输出报告
artex-loop pipeline \
  --payloads labs/sqli-labs/payloads.jsonl \
  --baselines labs/sqli-labs/baselines.json \
  --campaign-id c-demo \
  --lab-id sqli-labs \
  --report reports/c-demo.json
```

其他子命令包括 `campaign`、`capture`、`replay`、`archive`、`text-baseline`、`request-baseline`、`evaluate`、`mutate-payload`。

> Windows 的 Git Bash 会把 `/Less-1/` 之类的参数当成路径转换，命令行前可加 `MSYS_NO_PATHCONV=1`；项目内所有本地 HTTP 请求已设置 `trust_env=False` 绕过系统代理。

## 配置说明

配置优先级：**进程环境变量 > 项目根目录 `.env` > 代码默认值**。控制台与检测网关会自动加载 `.env`。从 [.env.example](.env.example) 复制为 `.env` 后按需修改；`python -m advloop bootstrap` 会自动生成 `.env` 与 `artex/.env` 并补全随机密钥。

### 配置文件

| 路径 | 作用 | 是否提交 |
| --- | --- | --- |
| `.env` | 本地运行配置（端口、网关模式、远程靶场等） | 否 |
| `artex/.env` | ARTEX 部署配置（数据库密码、令牌、数据目录等） | 否 |
| `config/models.json` | 模型 profile 清单（HTTP 检测服务地址与调用配置） | 是 |
| `labs/catalog.json` | 靶场目录、端口、技术栈与启停命令 | 是 |
| `.local/detector.json` | 当前检测器选择、阈值与动作模式 | 否 |

### 常用环境变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `ARTEX_URL` | `http://127.0.0.1:8787` | ARTEX 服务地址 |
| `ARTEX_PASSWORD` | 空 | 控制台首次连接 ARTEX 的密码；成功后写入本地凭据文件 |
| `ARTEX_CREDENTIALS` | `~/.artex-advloop/credentials.json` | 自动登录凭据文件路径 |
| `ARTEX_TARGET` | 自动探测 | 覆盖下发给 ARTEX 沙箱的网关主机地址 |
| `GATEWAY_URL` | `http://127.0.0.1:8080` | 默认检测网关地址 |
| `CONSOLE_HOST` / `CONSOLE_PORT` | `127.0.0.1` / `8090` | 控制台监听地址与端口；`0.0.0.0` 允许局域网访问（`.env.example` 默认） |
| `ADVLOOP_WSL_DISTRO` | `DockerEngine` | Windows 下运行 Docker 的 WSL 发行版 |
| `ADVLOOP_ENV_FILE` | `<root>/.env` | 自定义 `.env` 路径 |
| `VULFOCUS_URL` | 空 | Vulfocus 管理服务地址，配置后启用远程靶场 |
| `DOCKER_BUILD_PROXY` | 空 | 传给镜像构建的代理地址 |
| `ADVLOOP_SUBNET` | `172.16.254.0/24` | `advloop` 共享 Docker 网络子网 |

检测服务独立运行，权重路径、端口等由服务自身的启动参数决定，不属于本项目 `.env` 配置。提交或部署前可运行配置自检：

```bash
python -m project_config check
# 或安装项目后：artex-check check
```

## 数据与产物

以下目录为运行时产物，默认不提交到 Git：

| 路径 | 内容 |
| --- | --- |
| `dataset/raw/requests.jsonl` | 网关录制的原始请求、检测结果与网关动作 |
| `dataset/samples/<campaign>.jsonl` | 回填真值后的样本 |
| `dataset/versions/` | 冻结的数据集版本与元数据 |
| `reports/campaigns/<campaign>.json` | 实验归档：配置快照、日志、指标与状态 |
| `reports/token-usage/<campaign>.json` | ARTEX Token 用量快照 |
| `labs/<lab>/gt/` | 靶场真值日志（MariaDB general log / Juice Shop JSONL / 其他） |
| `logs/` | 部署、启动、停止、网关运行日志 |

实验配置会在创建时快照写入归档，之后再修改 LLM、网关模式或检测器，不会改变已有历史实验的可复现结果。

## 测试与 CI

```bash
# 单元测试
.venv/bin/python -m pytest -q

# 校验所有 Compose 文件语法与变量展开
bash scripts/validate-compose.sh

# 本地 Docker 冒烟测试：启动 SQLi-Labs + gateway + dashboard，验证基线、注入真值、录制与控制台
python -m advloop smoke

# 生成 .env、构建镜像并运行冒烟测试
python -m advloop release
python -m advloop release --pull
```

GitHub Actions 工作流：

- [.github/workflows/ci.yml](.github/workflows/ci.yml)：在 Ubuntu 与 Windows 的 Python 3.12 上按 `requirements.lock` 安装依赖并运行 `pytest`；另一个作业执行 `bash scripts/validate-compose.sh`。
- [.github/workflows/smoke.yml](.github/workflows/smoke.yml)：手动触发或每周运行一次完整 Docker 冒烟测试，验证 SQLi-Labs、网关、控制台和数据库真值链路。

## 项目结构

```text
artex-advloop/
├── advloop/          # 跨平台启动器（preflight / bootstrap / up / down / status / smoke / release）
├── artex/            # ARTEX 攻击框架部署（Docker Compose）
├── gateway/          # 检测网关（反向代理、请求归一化、规则/模型检测、录制、适配器）
├── groundtruth/      # 真值采集：数据库日志、SQL 结构差异、canary 辅助
├── artex_adapter/    # ARTEX API 客户端、流量提取、多步请求回放
├── loop/             # 闭环编排、自动化 campaign、评估、归档、变异
├── dashboard/        # 控制台（FastAPI + 原生 ES Module 前端）
├── labs/             # 十个 Docker 靶场、目录与基线和载荷
├── config/           # models.json 模型配置清单
├── scripts/          # 靶场生命周期、部署、冒烟、代理等脚本
├── tests/            # pytest 单元测试
├── docs/             # 设计、模型接入、部署路线、候选靶场文档
├── compose.yaml      # 统一 Compose（gateway / dashboard）
└── pyproject.toml    # 项目元数据、依赖与命令入口
```

控制台前端是无构建步骤的原生 ES Module：`dashboard/static/index.html` 为页面骨架，`css/` 为设计令牌与页面样式，`js/core/` 负责 API、状态存储与路由，`js/views/` 负责总览、检测器配置、环境与设置，`review.js` 为总览内嵌的请求复核面板。

## 设计文档

- [docs/adversarial-loop-design.md](docs/adversarial-loop-design.md)：实验链路、组件边界、真值口径、数据集与评估设计
- [SQL 真值判定方案评审与加固建议](docs/truth-judgment-review-and-hardening.md)：逐条核对真值判定方案的评审意见，记录修正说明、改进优先级与待确认设计决策。
- [docs/model-profiles.md](docs/model-profiles.md)：`config/models.json` 字段、统一协议与模型接入流程
- [docs/deployment-roadmap.md](docs/deployment-roadmap.md)：跨环境部署改造方案与实施状态
- [docs/lab-candidates.md](docs/lab-candidates.md)：候选靶场清单与接入建议
- [docs/multi-attack-platform-design.md](docs/multi-attack-platform-design.md)：从 SQLi 扩展到多攻击类型 Web 靶场的平台设计
- [docs/attack-type-parity-design.md](docs/attack-type-parity-design.md)：攻击类型并列化原则、SQLi 默认假设审查结论与改造验收标准
- [labs/README.md](labs/README.md)：十个靶场的入口覆盖、真值机制与维护说明

## 使用边界与安全

- 本项目仅用于**授权的本地安全实验与检测器评估**。靶场入口只绑定 `127.0.0.1`，请勿将控制台、检测网关、ARTEX 或靶场暴露到公网。
- `.env`、`.local/`、`logs/`、`dataset/` 产物、`reports/` 归档、ARTEX 凭据与 LLM API Key 都不应提交；请使用 `.env.example` 作为模板。
- 真实攻击模式依赖 ARTEX 与可用的 LLM；没有配置 LLM 时可使用模拟回放模式验证闭环。
- 远程 Vulfocus 靶场只支持真实攻击模式；当前仅接入 SQLi 类型，优先使用平台 general log 做 SQL 级真值判定，日志不可用时退化为响应报错/耗时判定。
- 自动模型训练与模型自动晋级尚未接入；外部模型可通过 `config/models.json` 注册、测试并手动应用，模型服务需独立部署并实现 `advloop-detect-v1` 协议。
- Windows 部署默认要求 WSL2 中存在可用的 Docker Engine 发行版；Docker 位于其他发行版时请设置 `ADVLOOP_WSL_DISTRO`。
