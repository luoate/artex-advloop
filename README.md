# ARTEX AdvLoop

[![CI](https://github.com/luoate/artex-advloop/actions/workflows/ci.yml/badge.svg)](https://github.com/luoate/artex-advloop/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Docker Compose](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](https://docs.docker.com/compose/)

面向 SQL 注入检测的闭环对抗实验平台：把 **ARTEX 攻击智能体、检测网关、可控靶场、请求级真值和控制台** 串成一个可复现的实验闭环，用于评估、对比和迭代 SQLi 检测器。

ARTEX 在受控靶场上自主发起 SQL 注入尝试，检测网关实时检测并记录流量，靶场通过数据库日志给出客观真值，控制台完成实验管理、请求复核、人工标注、样本导出与检测器评估。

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
| 检测网关 | 8080–8086 七个独立网关，按靶场隔离上游；支持规则检测器（Rules v0）和模型检测器，支持 `observe`（只记录）与 `block`（检出后返回 403）。 |
| 请求级真值 | 网关以 `X-GT-Request-ID` 标记每个请求；靶场数据库日志按请求 ID 归属 SQL，对比基线与实际查询结构、响应耗时，判定注入是否真正生效。 |
| 六个本地靶场 | SQLi-Labs、DVNA、DVWA、Juice Shop、bWAPP、Vulnado 全部使用 Docker Compose 独立运行；入口绑定 `127.0.0.1`，数据库端口不暴露。 |
| 远程靶场 | 接入 Vulfocus 管理服务，按需启停远程环境，经 8086 网关动态转发；暂无数据库日志时使用响应报错和耗时特征判定。 |
| 可视化控制台 | 实验总览、实时请求复核、请求/响应报文、真值证据、攻击链路图、历史实验、Token 用量、检测器配置、靶场启停与重置。 |
| 复核与数据集 | 按分类、路由、状态码、关键词筛选请求；支持人工标注、导出当前筛选样本为 JSONL；支持冻结数据集版本、登记外部预测运行并对比两次运行。 |
| 模型服务接入 | 模型配置统一写在 `config/models.json`；内置 `http-v1` 与 `http-json` 适配器，支持本地 `command` 运行时管理或外部推理服务。 |
| 跨平台部署 | Python 启动器 `python -m advloop` 统一 Windows（WSL + Docker Engine）与 Linux/macOS；另提供根目录统一 Compose 部署。 |

## 系统架构

```mermaid
flowchart LR
    A["ARTEX 攻击框架<br/>:8787"] -->|"攻击流量"| G["检测网关<br/>:8080-8086"]
    G -->|"放行 / 阻断"| L["靶场入口<br/>:18080-18085"]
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
| 检测网关 | `http://127.0.0.1:8080`–`8086` | 8080–8085 对应六个本地靶场，8086 为远程靶场动态上游 |
| 控制台 | `http://127.0.0.1:8090` | FastAPI + 静态前端 |
| 本地模型服务 | `http://127.0.0.1:8091` | 可选，仅在使用本地模型检测器时启动 |
| 靶场入口 | `http://127.0.0.1:18080`–`18085` | 只绑定本机回环，供浏览器或网关访问 |

### 本地靶场

| 靶场 | 本地入口 | 网关端口 | 技术栈与真值方式 |
| --- | --- | --- | --- |
| SQLi-Labs | `http://127.0.0.1:18080` | 8080 | PHP + MariaDB；general log + `@gt_req`，覆盖全部 69 个 `Less-*` 课程 |
| DVNA | `http://127.0.0.1:18082` | 8081 | Node.js + MariaDB；general log + `@gt_req`，原生 SQL 拼接入口 |
| DVWA | `http://127.0.0.1:18081` | 8082 | PHP + MariaDB；支持 low / medium / high 三档，覆盖 SQLi 与 SQLi Blind |
| Juice Shop | `http://127.0.0.1:18083` | 8083 | Node.js + SQLite；Sequelize 查询写入 JSONL，按请求 ID 归属 |
| bWAPP | `http://127.0.0.1:18084` | 8084 | PHP + MariaDB；覆盖 `sqli_1`–`sqli_17` 多种输入方式与三档难度 |
| Vulnado | `http://127.0.0.1:18085` | 8085 | Java + PostgreSQL；`log_statement=all` 与应用名标记 |

所有靶场默认关闭。新建实验时控制台会自动启动所选靶场，实验结束或停止后自动关闭；普通关闭保留数据卷，重置会清空该靶场数据并重新初始化种子。各靶场的入口覆盖范围、真值埋点细节见 [labs/README.md](labs/README.md)。

## 环境要求

- Python **3.11+**（CI 在 Python 3.12 上验证）
- Docker Engine 与 Docker Compose v2
- Windows 额外需要 WSL2 发行版运行 Docker（默认发行版名 `DockerEngine`，可通过 `.env` 中的 `ADVLOOP_WSL_DISTRO` 修改）
- 至少一个 LLM 配置（仅 `live` 真实攻击模式需要；`simulated` 模拟回放不需要）
- 可选：本地模型推理依赖（`pip install -e ".[model]"`）与模型权重文件，仅在启用本地模型检测器时需要

端口 `8090`、`8787`、`8080–8086`、`18080–18085`、`8091` 在首次启动前应空闲。

## 快速开始

### Windows 一键部署

确认已安装 Python 3.11+ 和带 Docker Engine 的 WSL2 发行版后，在项目根目录执行：

```bat
deploy-artex-advloop.bat
```

脚本会自动完成：创建 `.venv` 并安装依赖、生成根目录 `.env` 与 `artex/.env`、运行配置自检、构建六个靶场镜像，并启动 ARTEX、检测网关和控制台。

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

- `bootstrap --skip-install`：跳过依赖安装；`--skip-lab-images`：跳过六个靶场镜像构建；`--model`：安装本地模型依赖 `.[model]`；`--docker-proxy-port 7897`：配置 Docker 拉取代理。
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

根目录 `compose.yaml` 把检测网关与控制台容器化，并通过共享网络 `advloop` 与六个本地靶场、远程靶场及 ARTEX 互联：

```bash
docker compose up -d --build                # gateway（8080-8086）与 dashboard（8090）
docker compose --profile model up -d        # 可选：额外启动本地模型服务（8091）
docker compose down                         # 停止核心容器，保留挂载的数据目录
```

- **gateway**：容器内运行 `python -m gateway.multi`，在 8080–8086 启动七个网关进程；前六个上游使用共享网络中的靶场 ingress 服务名，8086 为远程靶场动态上游网关。
- **dashboard**：容器内通过 `http://gateway:808x` 访问网关、通过 `http://artex:8787` 访问 ARTEX；应用检测器配置时通过挂载的 Docker Socket 重启 `gateway` 容器。
- **model（可选 profile）**：权重目录默认为 `./models`（`MODELS_DIR` 可覆盖）；容器模式下模型 profile 的 `base_url` 应写成共享网络地址（例如 `http://model:8091`）。
- **labs / artex**：六个靶场的 ingress 与 `artex/docker-compose.yml` 的 ARTEX 服务都以 external 方式加入 `advloop` 网络。根 `compose.yaml` 或 `advloop up` 会自动创建该网络；单独启动靶场前可先执行 `docker network create advloop`。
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

- **靶场**：六个本地靶场之一，或“远程靶场 · Vulfocus”列表中的环境；
- **难度**：DVWA / bWAPP 可选 low / medium / high；
- **模式**：`真实`（ARTEX + LLM）或 `模拟`（回放预置载荷）；
- **最长运行时间**：1–240 分钟，以及可选的实验目标描述。

启动后，页面会自动切换到新轮次。运行期间可查看实时请求复核面板、探索链路图、ARTEX 运行日志和 Token 用量；实验运行中会锁定表单并禁止修改检测器配置，避免中断当前任务。

### 4. 复核、标注与评估

- **请求复核**：按“全部 / 未检出 / 成功注入 / 已检出”筛选，按路由、状态码和关键词查询；默认只显示带有效 Payload 的请求，可随时取消。
- **请求详情**：查看完整请求报文、响应报文、网关动作、真值结论与数据库日志证据；HTML 响应支持原文/渲染页面切换。
- **人工标注**：对样本进行独立标注；归档后改为读取归档视图。
- **导出**：将当前筛选条件下的样本导出为 JSONL，包含请求/响应报文、Payload、检测结果与真值证据。
- **数据集与对比**：通过冻结接口将已标注实验锁定为数据集版本，登记外部模型或检测器在该版本上的预测运行并比较指标与逐行差异（API 支持，详见设计文档）。

## 靶场管理

六个靶场统一通过 `scripts/labs-docker.sh` 管理，结构一致：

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
- **镜像构建**：`labs-docker.sh` 按源码指纹复用已有镜像，源码变化时才重新构建；首次启动时如存在迁移快照（`.local/migrations/`）会导入专属数据卷。
- **会话刷新**：DVNA、DVWA、bWAPP 启动时会自动生成或刷新登录会话文件，供基线与回放请求复用。

在控制台“环境与设置 → 靶场运行与重置”中也可以手动启动、关闭或重置每个已接入靶场；候选靶场只作展示，不能启动。

### 远程靶场（Vulfocus）

在 `.env` 中配置 Vulfocus 管理服务地址并重启控制台：

```dotenv
VULFOCUS_URL=http://<管理服务地址>:18091
```

“新建实验”弹窗会出现“远程靶场 · Vulfocus”来源，可读取并筛选远程环境。实验开始时控制台自动调用远程服务启动环境、等待入口地址就绪，并把地址写入 `.local/remote-upstream.json` 供 8086 网关动态转发；实验结束后自动停止远程环境并清理动态上游。

远程靶场仅支持 `live` 模式；由于没有数据库真值日志，判定使用响应报错特征（`error_based`）与同端点耗时基线（`time_based`）。

## 检测网关与模型接入

### 网关模式

- `observe`：只记录请求与检测结果，全部放行；适合新模型上线前的召回与误报评估。
- `block`（默认）：检测器判定为 SQLi 的请求由网关直接返回 `403 {"blocked": true, "reason": "sqli"}`，不会到达靶场；其余请求继续转发。

判定结果和请求元数据写入 `dataset/raw/requests.jsonl`。被阻断的请求不会出现在靶场数据库日志中，评估时按“未注入 / 不适用”处理。

### 检测器配置

在控制台“检测器配置”页选择检测器（Rules v0 或 `config/models.json` 中登记的模型 profile），设置阈值、`observe`/`block` 模式和模型超时，测试通过后点击“应用并重启网关”。当前选择保存在 `.local/detector.json`；实验运行期间禁止修改检测器配置。

模型配置的唯一来源是 [config/models.json](config/models.json)，支持：

- `http-v1`：统一模型服务协议，提供 `GET /health` 与 `POST /v1/detect`；
- `http-json`：通过 `options` 映射任意 JSON 推理服务的路径和字段；
- 自定义适配器：`gateway/detector/adapters/` 下新增并注册；
- `runtime.kind: "command"`：由控制台启动/停止本地模型进程；`external`：只连接已启动的外部服务；
- `expected_model_version`：启动与探测时核对版本，不一致或服务不健康时按 `on_error` 处理或回退规则检测器。

完整的模型清单、字段说明与适配器示例见 [docs/model-profiles.md](docs/model-profiles.md) 与 [model_service/README.md](model_service/README.md)。

### 默认本地模型（可选）

仓库默认 profile 为 `distilbert-svm-seed42`（DistilBERT `[CLS]` 向量 + SVM 分类器），脚本位于 `model_service/`，监听 `127.0.0.1:8091`。模型权重不在仓库中，需要在 `.env` 配置权重路径并安装推理依赖：

```bash
pip install -e ".[model]"
```

```dotenv
SQLI_SVM_PYTHON={root}/path/to/python
SQLI_SVM_MODEL_PATH={root}/path/to/main_svm_seed42.pkl
```

权重缺失或服务未就绪时，该模型不可用，网关自动回退到规则检测器。推理时还需要 `torch`、`transformers`、`scikit-learn` 以及 `distilbert-base-uncased` 编码器缓存（首次使用可能需要联网下载）。

在控制台“检测器配置”页可以直接“启动模型服务”和“停止模型服务”，无需重启整个项目。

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

配置优先级：**进程环境变量 > 项目根目录 `.env` > 代码默认值**。控制台、检测网关与模型运行时会自动加载 `.env`。从 [.env.example](.env.example) 复制为 `.env` 后按需修改；`python -m advloop bootstrap` 会自动生成 `.env` 与 `artex/.env` 并补全随机密钥。

### 配置文件

| 路径 | 作用 | 是否提交 |
| --- | --- | --- |
| `.env` | 本地运行配置（端口、网关模式、模型路径、远程靶场等） | 否 |
| `artex/.env` | ARTEX 部署配置（数据库密码、令牌、数据目录等） | 否 |
| `config/models.json` | 模型 profile 清单与运行时定义 | 是 |
| `labs/catalog.json` | 靶场目录、端口、技术栈与启停命令 | 是 |
| `.local/detector.json` | 当前检测器选择、阈值与动作模式 | 否 |
| `.local/labs.json` | 旧的靶场启用覆盖配置（仅兼容保留） | 否 |

### 常用环境变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `ARTEX_URL` | `http://127.0.0.1:8787` | ARTEX 服务地址 |
| `ARTEX_PASSWORD` | 空 | 控制台首次连接 ARTEX 的密码；成功后写入本地凭据文件 |
| `ARTEX_CREDENTIALS` | `~/.artex-advloop/credentials.json` | 自动登录凭据文件路径 |
| `ARTEX_TARGET` | 自动探测 | 覆盖下发给 ARTEX 沙箱的网关主机地址 |
| `GATEWAY_URL` | `http://127.0.0.1:8080` | 默认检测网关地址 |
| `GATEWAY_MODE` | `block` | 网关动作模式：`observe` / `block` |
| `CONSOLE_HOST` / `CONSOLE_PORT` | `127.0.0.1` / `8090` | 控制台监听地址与端口 |
| `ADVLOOP_WSL_DISTRO` | `DockerEngine` | Windows 下运行 Docker 的 WSL 发行版 |
| `ADVLOOP_ENV_FILE` | `<root>/.env` | 自定义 `.env` 路径 |
| `MODELS_DIR` | `<root>/models` | 模型权重目录，对应配置中的 `{models}` 占位符 |
| `SQLI_SVM_PYTHON` | `{venv_python}` | 本地 DistilBERT-SVM 使用的 Python 解释器 |
| `SQLI_SVM_MODEL_PATH` | 无 | 本地 DistilBERT-SVM 的 SVC 权重路径 |
| `VULFOCUS_URL` | 空 | Vulfocus 管理服务地址，配置后启用远程靶场 |
| `DOCKER_BUILD_PROXY` | 空 | 传给镜像构建的代理地址 |
| `ADVLOOP_SUBNET` | `172.16.254.0/24` | `advloop` 共享 Docker 网络子网 |

`config/models.json` 支持占位符：`{root}`、`{working_dir}`、`{models}`、`{venv_python}`、`{env:NAME}` 与 `{env:NAME:-默认值}`。完整模板和说明见 [.env.example](.env.example)。提交或部署前可运行配置自检：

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
python -m advloop release --pull --with-model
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
├── model_service/    # 本地模型推理服务（通用 HTTP 接口 + DistilBERT-SVM 后端）
├── labs/             # 六个 Docker 靶场、目录与基线和载荷
├── config/           # models.json 模型配置清单
├── scripts/          # 靶场生命周期、部署、冒烟、代理等脚本
├── tests/            # pytest 单元测试
├── docs/             # 设计、模型接入、部署路线、候选靶场文档
├── compose.yaml      # 统一 Compose（gateway / dashboard / 可选 model）
└── pyproject.toml    # 项目元数据、依赖与命令入口
```

控制台前端是无构建步骤的原生 ES Module：`dashboard/static/index.html` 为页面骨架，`css/` 为设计令牌与页面样式，`js/core/` 负责 API、状态存储与路由，`js/views/` 负责总览、检测器配置、环境与设置，`review.js` 为总览内嵌的请求复核面板。

## 设计文档

- [docs/adversarial-loop-design.md](docs/adversarial-loop-design.md)：实验链路、组件边界、真值口径、数据集与评估设计
- [docs/model-profiles.md](docs/model-profiles.md)：`config/models.json` 字段、适配器与模型接入流程
- [docs/deployment-roadmap.md](docs/deployment-roadmap.md)：跨环境部署改造方案与实施状态
- [docs/lab-candidates.md](docs/lab-candidates.md)：候选靶场清单与接入建议
- [labs/README.md](labs/README.md)：六个靶场的入口覆盖、真值机制与维护说明
- [model_service/README.md](model_service/README.md)：模型服务协议与新增后端步骤

## 使用边界与安全

- 本项目仅用于**授权的本地安全实验与检测器评估**。靶场入口只绑定 `127.0.0.1`，请勿将控制台、检测网关、ARTEX 或靶场暴露到公网。
- `.env`、`.local/`、`logs/`、`dataset/` 产物、`reports/` 归档、ARTEX 凭据与 LLM API Key 都不应提交；请使用 `.env.example` 作为模板。
- 真实攻击模式依赖 ARTEX 与可用的 LLM；没有配置 LLM 时可使用模拟回放模式验证闭环。
- 远程 Vulfocus 靶场只支持真实攻击模式，且由于缺少数据库真值日志，只提供基于响应特征的判定。
- 自动模型训练与模型自动晋级尚未接入；外部模型可通过 `config/models.json` 注册、测试并手动应用，权重文件与本地模型解释器需按 `.env` 自行准备。
- Windows 部署默认要求 WSL2 中存在可用的 Docker Engine 发行版；Docker 位于其他发行版时请设置 `ADVLOOP_WSL_DISTRO`。
