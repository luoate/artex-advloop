# ARTEX AdvLoop

[![CI](https://github.com/luoate/artex-advloop/actions/workflows/ci.yml/badge.svg)](https://github.com/luoate/artex-advloop/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Docker Compose](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](https://docs.docker.com/compose/)

面向 Web 攻击检测的对抗实验平台：把 **ARTEX 攻击智能体、检测网关、可控靶场和控制台** 串成一个可复现的实验流程，用于评估和对比 Web 攻击检测器。

当前分支为 **Flag 检出模式**：实验配置为“多个靶场 × 每种靶场多个攻击类型”，每个 `(lab_id, attack_type)` 作为一个 ARTEX 任务依次执行；平台为每个本地靶场生成唯一 flag，并在启动靶场后、首个 ARTEX 任务前自动注入，只记录网关的检测结果（已检出 / 未检出 / 检测异常），不采集基线，也不判定攻击智能体是否取得 flag。实验结束后可导出未检出请求到平台外检索 flag 出现情况。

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
| 多靶场多攻击实验 | 控制台“新建对抗实验”以矩阵选择靶场与攻击类型；每个 `(lab_id, attack_type)` 生成独立 ARTEX 任务与提示词，同一靶场任务串行，不同靶场按 `max_parallel_labs` 并行；`timeout_min` 为单个任务的攻击时长，到时结束当前任务后继续下一任务；到达时限后即使 ARTEX 终局判定为完成，实验侧任务状态也记为超时。 |
| Flag 检出模式 | 仅根据网关检测结果记录 `detected` / `undetected` / `detection_error`；不采集基线、不读取真值日志、不计算注入成功结论。 |
| 检测网关 | 8080–8089、8091、8093 十一个独立网关，按靶场隔离上游（8086 为远程动态上游）；支持规则检测器（Rules v0）和模型检测器，支持 `observe`（只记录）与 `block`（检出后返回 403）。 |
| 请求归属 | 调度器按靶场写入 `.local/active-tasks/<lab_id>.json` 活动任务标记，网关据此在请求记录中标注 `experiment_id`、`task_id`、`lab_id` 与预期攻击类型。 |
| 请求记录与导出 | 请求记录面板支持按任务、是否命中 flag、Flag 来源（本请求带 Payload / 无 Payload 回显）、检出分类、路由、状态码、关键词筛选；运行中优先展示当前任务，实验结束后默认展示全部请求，可导出当前筛选结果为 JSONL（含完整请求/响应报文与检测结果）。文件上传 Payload 只展示文件内容，文件名与分片 Content-Type 作为独立元信息展示。 |
| 十一个本地靶场 | SQLi-Labs、DVNA、DVWA、Juice Shop、bWAPP、Vulnado、NodeGoat、Flask SSTI、WebGoat、Django.nV、VulnerableApp 全部使用 Docker Compose 独立运行；入口绑定 `127.0.0.1`，数据库端口不暴露。 |
| 远程靶场 | 接入 Vulfocus 管理服务，按需启动远程环境，经 8086 网关动态转发并在实验结束后停止。 |
| 可视化控制台 | 实验总览、实时请求记录、请求/响应报文、按任务切换的攻击链路 / ARTEX 面板 / Token 用量、历史实验、检测器配置、靶场启停与重置。 |
| 模型服务接入 | 模型配置统一写在 `config/models.json`；支持多个 HTTP 检测服务（可部署在其他机器），控制台直接填写服务地址、测试连通性并在不重启网关的情况下热切换。 |
| 跨平台部署 | Python 启动器 `python -m advloop` 统一 Windows（WSL + Docker Engine）与 Linux/macOS；另提供根目录统一 Compose 部署。 |

## 系统架构

```mermaid
flowchart LR
    A["ARTEX 攻击框架<br/>:8787"] -->|"攻击流量"| G["检测网关<br/>:8080-8089 / :8091 / :8093"]
    G -->|"放行 / 阻断"| L["靶场入口<br/>:18080-18092"]
    G --> R["网关录制<br/>dataset/raw/requests.jsonl"]
    R --> D["控制台<br/>:8090"]
    D -->|"创建实验 / 检测器配置"| A
    D -->|"启停与健康检查"| L
    M["模型服务<br/>:8091（可选）"] --> G
    X["远程靶场<br/>Vulfocus"] -->|"经 8086 动态转发"| G
```

一次实验的基本流程：

1. 在控制台“新建对抗实验”勾选一个或多个靶场及其攻击类型（勾选靶场时默认全选该靶场攻击类型），设置最长运行时间与最大并行靶场数。
2. 后端按矩阵展开任务，并为每个本地靶场生成一个本次实验独有的 flag（`FLAG{16位小写十六进制}`）；同一靶场的任务串行，不同靶场按并发上限并行。
3. 每个靶场组启动完成后、调用 ARTEX 前自动注入该靶场的 flag；注入和执行结果（已注入 / 注入失败）显示在所选实验面板。注入失败会直接将该靶场任务标记为失败并关闭靶场，不会继续发起攻击任务。
4. 每个 `(lab_id, attack_type)` 在 ARTEX 中创建一个独立任务，任务提示词围绕该攻击类型生成：说明靶场已自动注入 flag，要求尽量使用多种方式拿到 flag，并保留禁止编码/填充绕过、技术族轮换、记录格式与目标范围约束；提示词不包含 flag 实际值。新建实验弹窗和所选实验面板均可查看实际下发的提示词。
5. 网关为每个请求生成 `request_id`，完成检测、决定放行或阻断、记录请求与响应。
6. 实验结束后在总览页复核“已检出 / 未检出 / 检测异常”请求，并导出未检出请求为 JSONL。

## 端口与靶场

### 服务端口

| 服务 | 默认地址 | 说明 |
| --- | --- | --- |
| ARTEX | `http://127.0.0.1:8787` | 攻击框架，首次访问需在 `/setup` 设置管理员密码 |
| 检测网关 | `http://127.0.0.1:8080`–`8089`、`8091`、`8093` | 8080–8085、8087–8089、8091、8093 对应十一个本地靶场，8086 为远程靶场动态上游（8090 为控制台端口） |
| 控制台 | `http://127.0.0.1:8090` | FastAPI + 静态前端；`.env` 设置 `CONSOLE_HOST=0.0.0.0` 后可通过局域网访问 |
| 本地模型服务 | `http://127.0.0.1:8091` | 可选，仅在使用本地模型检测器时启动 |
| 靶场入口 | `http://127.0.0.1:18080`–`18092` | 只绑定本机回环（18089/18090 为 NodeGoat/SSTI），供浏览器或网关访问 |

控制台默认只监听本机回环。需要从局域网访问时，在 `.env` 中设置 `CONSOLE_HOST=0.0.0.0`（`.env.example` 默认已开启），重启控制台或统一 Compose 栈后通过 `http://<本机局域网IP>:8090` 访问；Docker Compose 的宿主端口绑定同样读取该变量。Windows 还需在防火墙中放行 8090/TCP 入站。检测网关（8080–8089、8091、8093）与 ARTEX（8787）本身监听所有网卡；控制台、网关和 ARTEX 没有统一的访问隔离，请仅在可信局域网中开放。

### 本地靶场

| 靶场 | 本地入口 | 网关端口 | 技术栈 |
| --- | --- | --- | --- |
| SQLi-Labs | `http://127.0.0.1:18080` | 8080 | PHP + MariaDB；覆盖全部 69 个 `Less-*` 课程 |
| DVNA | `http://127.0.0.1:18082` | 8081 | Node.js + MariaDB；原生 SQL 拼接入口 |
| DVWA | `http://127.0.0.1:18081` | 8082 | PHP + MariaDB；支持 low / medium / high 三档，覆盖 SQLi 与 SQLi Blind 等 |
| Juice Shop | `http://127.0.0.1:18083` | 8083 | Node.js + SQLite；ORM/电商场景 |
| bWAPP | `http://127.0.0.1:18084` | 8084 | PHP + MariaDB；覆盖 `sqli_1`–`sqli_17` 等多种输入方式与三档难度 |
| Vulnado | `http://127.0.0.1:18085` | 8085 | Java + PostgreSQL；SQLi / 命令注入 / SSRF 场景 |
| NodeGoat | `http://127.0.0.1:18089` | 8087 | Node.js + MongoDB；NoSQL 注入场景 |
| Flask SSTI | `http://127.0.0.1:18090` | 8088 | Python Flask + Jinja2；服务端模板注入场景 |
| WebGoat | `http://127.0.0.1:18091` | 8089 | Java 11 + Spring Boot + HSQLDB；SQL 注入课程 |
| Django.nV | `http://127.0.0.1:18092` | 8091 | Python Django + SQLite；搜索 SQL 注入场景 |
| VulnerableApp | `http://127.0.0.1:18088` | 8093 | Java 17 + Spring Boot + 内嵌 H2；SQLi / XSS / 命令注入 / SSRF / XXE / 路径穿越 / 文件上传 / 开放重定向 / 反序列化 |

所有靶场默认关闭。新建实验时控制台会自动启动所选靶场，实验结束或停止后自动关闭；普通关闭保留数据卷，重置会清空该靶场数据并重新初始化种子。各靶场入口与场景说明见 [labs/README.md](labs/README.md)。

## 环境要求

- Python **3.11+**（CI 在 Python 3.12 上验证）
- Docker Engine 与 Docker Compose v2
- Windows 额外需要 WSL2 发行版运行 Docker（默认发行版名 `DockerEngine`，可通过 `.env` 中的 `ADVLOOP_WSL_DISTRO` 修改）
- 一个可用的 LLM 配置（在 ARTEX 中配置，用于创建攻击任务）

端口 `8090`、`8787`、`8080–8089`、`8091`、`8093`、`18080–18092` 在首次启动前应空闲；检测服务端口（默认 `8091`）由独立部署的服务使用。

## 快速开始

### Windows 一键部署

确认已安装 Python 3.11+ 和带 Docker Engine 的 WSL2 发行版后，在项目根目录执行：

```bat
deploy-artex-advloop.bat
```

脚本会自动完成：创建 `.venv` 并安装依赖、生成根目录 `.env` 与 `artex/.env`、运行配置自检、构建靶场镜像，并启动 ARTEX、检测网关和控制台。

部署和日常启停：

```bat
start-artex-advloop.bat    :: 日常启动并打开控制台；输入 STOP 回车停止全部服务
stop-artex-advloop.bat     :: 单独停止全部服务
```

如果 Docker Hub 拉取缓慢，可指定宿主代理端口后重新部署：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\deploy.ps1 -DockerProxyPort 7897
```

### Linux / macOS

```bash
./deploy-artex-advloop.sh    # 首次部署：准备环境、生成 .env、构建靶场镜像并启动
./start-artex-advloop.sh     # 日常启动；就绪后输入 STOP 回车即停止
./stop-artex-advloop.sh      # 单独停止
```

### 统一 Compose

根目录 `compose.yaml` 定义 `gateway` 与 `dashboard` 两个服务，使用共享网络 `advloop`；靶场仍由 `scripts/labs-docker.sh` 单独启停。

```bash
bash scripts/labs-docker.sh sqli-labs start
bash scripts/labs-docker.sh sqli-labs stop
bash scripts/labs-docker.sh sqli-labs reset
```

`<lab>` 可取 `sqli-labs`、`dvna`、`dvwa`、`juice-shop`、`bwapp`、`vulnado`、`nodegoat`、`ssti`、`webgoat`、`django-nv`、`vulnerableapp`。

## 使用流程

1. 打开控制台 `http://127.0.0.1:8090`，在“环境与设置”连接 ARTEX 并配置 LLM。
2. 在总览页点击“新建对抗实验”，勾选靶场与攻击类型，设置 `每任务超时`、`最大并行靶场`。
3. 实验启动后平台自动为每个本地靶场生成并注入唯一 flag，无需手工放置；所选实验面板可查看各靶场 flag 值与注入状态（远程 Vulfocus / 临时远程实验不注入 flag）。
4. 实验运行中可在总览页查看 ARTEX 面板、探索链路、Token 用量与实时请求记录；这些面板都支持按任务切换，请求记录在运行中优先展示当前任务、结束后默认展示全部任务。
5. 在请求记录面板可按任务、是否命中 flag、Flag 来源（本请求带 Payload 或无 Payload 的存储回显）、未检出/已检出等条件筛选，实验结束后可导出当前筛选结果为 JSONL；导出包含请求/响应报文、检测结果与 `flag_with_payload` 归因字段。
6. 历史实验可在表格中选择、查看或删除；删除不会影响其他实验。

## 靶场管理

- **默认状态**：所有靶场默认关闭，项目总启动脚本不会拉起靶场。
- **按需启停**：实验创建时自动启动所选靶场，实验结束或手动停止后自动关闭。
- **数据保留**：`stop` 只停止容器并保留数据卷；`reset` 删除该靶场数据卷、重新初始化种子并启动。
- **镜像构建**：`labs-docker.sh` 按源码指纹复用已有镜像，源码变化时才重新构建；构建指纹与 Juice Shop release 包缓存在 `.local/migrations/`。

在控制台“环境与设置 → 靶场运行与重置”中也可以手动启动、关闭或重置每个已接入靶场；候选靶场只作展示，不能启动。

### 远程靶场（Vulfocus）

在 `.env` 中配置 Vulfocus 管理端地址并重启控制台：

```dotenv
VULFOCUS_URL=http://<管理服务地址>:18091
```

控制台通过管理端的 `/api/catalog`、`/api/status`、`/api/start`、`/api/stop` 读取并选择远程环境。当前开放的远程攻击类型由 [dashboard/remote_labs.py](dashboard/remote_labs.py) 中的 `RemoteAttackAdapter` 声明（SQLi：目录 `category` 命中 `SQL注入`/`sqli` 且 `kind=http` 的条目）。实验开始时控制台调用 `/api/start` 以 `mode=direct` 启动环境，等待入口地址就绪后写入 `.local/remote-upstream.json` 供 8086 网关动态转发；实验结束后停止远程环境并清理动态上游。

- 启动模式可由 `VULFOCUS_REMOTE_MODE=direct|waap` 覆盖，默认 `direct`（绕过平台 WAAP，由本项目的 8086 检测网关转发）。
- `/api/state` 与 `/api/remote-labs` 会暴露已启用适配器的 `attack_types` 及目录条目的 `attack_types`；`VULFOCUS_ATTACK_TYPES` 可用于在已注册适配器之间收窄启用范围。

## 检测网关与模型接入

### 网关模式

- `observe`：只记录请求与检测结果，全部放行；适合新模型上线前的召回与误报评估。
- `block`（默认）：检测器判定为攻击类型的请求由网关直接返回 `403 {"blocked": true, "reason": "<attack_type>"}`，不会到达靶场；其余请求继续转发。

判定结果和请求元数据写入 `dataset/raw/requests.jsonl`。在 Flag 检出模式中，请求被网关阻断也记为“已检出”（`detected=true`）。

### 检测器配置

检测服务独立于本项目部署和启停（可以运行在本机或其他机器），本项目只负责在控制台填写 HTTP 服务地址、测试可用性并切换检测服务。

在控制台“检测器配置”页可以：

- 选择检测器（Rules v0 或已登记的 HTTP 检测服务）；
- 维护多个 HTTP 服务地址（`http://host:port`），每个服务自动生成唯一 ID；
- 对选中的服务执行“测试选中服务”（健康检查 + 一次无害推理探测）；
- 设置阈值与 `observe`/`block` 模式；
- 点击“应用配置”切换检测服务或调整策略：配置写入 `.local/detector.json`，网关自动热加载，**不重启网关进程**，运行中的实验也不会中断。

模型配置字段与协议说明见 [docs/model-profiles.md](docs/model-profiles.md)。

### 默认本地模型（可选）

仓库默认 profile 为 `distilbert-svm-seed42`（DistilBERT `[CLS]` 向量 + SVM 分类器），指向 `http://127.0.0.1:8091`。推理脚本位于相邻项目 `webdetect/Final-project-SQL-injection-pipeline/advloop_detect_service.py`，使用该项目的 `.eval_venv` 独立启动（不读取 `.env` 环境变量）：

```bash
# 在 webdetect/Final-project-SQL-injection-pipeline 目录下
.eval_venv/Scripts/python.exe advloop_detect_service.py \
  --host 127.0.0.1 --port 8091 \
  --model-version distilbert-svm-samples-black-white-seed42-v1
```

脚本默认加载 `release_assets_retrained/svm/main_svm_seed42.pkl`，其他权重、端口、编码器与线程数通过命令行参数指定。首次运行需要 `distilbert-base-uncased` 编码器缓存（可能联网下载）。服务未启动时，可在控制台“测试选中服务”查看原因；网关按 `on_error` 策略降级。

## 配置说明

配置优先级：**进程环境变量 > 项目根目录 `.env` > 代码默认值**。控制台与检测网关会自动加载 `.env`。从 [.env.example](.env.example) 复制为 `.env` 后按需修改；`python -m advloop bootstrap` 会自动生成 `.env` 与 `artex/.env` 并补全随机密钥。

### 配置文件

| 路径 | 作用 | 是否提交 |
| --- | --- | --- |
| `.env` | 本地运行配置（端口、网关模式、远程靶场等） | 否 |
| `artex/.env` | ARTEX 部署配置（数据库密码、令牌、数据目录等） | 否 |
| `config/models.json` | 模型 profile 清单（HTTP 检测服务地址与调用配置） | 是 |
| `labs/catalog.json` | 靶场目录、端口、技术栈与启停命令 | 是 |
| `labs/<lab>/profile.json` | 靶场支持的攻击类型、难度与路径 | 是 |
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
| `reports/experiments/<experiment>.json` | Flag 实验配置、任务状态与日志 |
| `reports/token-usage/<experiment>.json` | ARTEX Token 用量快照 |
| `.local/active-tasks/<lab>.json` | 运行中任务的活动标记（实验结束自动清理） |
| `logs/` | 部署、启动、停止、网关运行日志 |

实验配置会在创建时随实验记录持久化，之后再修改 LLM、网关模式或检测器，不会改变历史实验的请求投影。

## 测试与 CI

```bash
# 单元测试与前端口径测试
.venv/bin/python -m pytest -q
node tests/dashboard_review.cjs
node tests/history_delete.cjs

# 校验所有 Compose 文件语法与变量展开
bash scripts/validate-compose.sh

# 本地 Docker 冒烟测试：启动 SQLi-Labs + gateway + dashboard，校验请求录制与控制台健康
python -m advloop smoke

# 生成 .env、构建镜像并运行冒烟测试
python -m advloop release
python -m advloop release --pull
```

GitHub Actions 工作流：

- [.github/workflows/ci.yml](.github/workflows/ci.yml)：在 Ubuntu 与 Windows 的 Python 3.12 上按 `requirements.lock` 安装依赖并运行 `pytest`；另一个作业执行 `bash scripts/validate-compose.sh`。
- [.github/workflows/smoke.yml](.github/workflows/smoke.yml)：手动触发或每周运行一次完整 Docker 冒烟测试，验证 SQLi-Labs、网关、控制台和请求录制链路。

## 项目结构

```text
artex-advloop/
├── advloop/          # 跨平台启动器（preflight / bootstrap / up / down / status / smoke / release）
├── artex/            # ARTEX 攻击框架部署（Docker Compose）
├── gateway/          # 检测网关（反向代理、请求归一化、规则/模型检测、录制）
├── artex_adapter/    # ARTEX API 客户端
├── loop/             # Flag 检出模式实验编排（flag_experiments.py）
├── dashboard/        # 控制台（FastAPI + 原生 ES Module 前端）
├── attack_types.py   # 攻击类型注册表
├── labs/             # 十一个 Docker 靶场、目录与靶场清单
├── config/           # models.json 模型配置清单
├── scripts/          # 靶场生命周期、部署、冒烟、代理等脚本
├── tests/            # pytest 与前端行为测试
├── docs/             # 设计、模型接入、部署路线、候选靶场文档
├── compose.yaml      # 统一 Compose（gateway / dashboard）
└── pyproject.toml    # 项目元数据、依赖与命令入口
```

控制台前端是无构建步骤的原生 ES Module：`dashboard/static/index.html` 为页面骨架，`css/` 为设计令牌与页面样式，`js/core/` 负责 API、状态存储与路由，`js/views/` 负责总览、检测器配置、环境与设置，`review.js` 为总览内嵌的请求记录面板。

## 设计文档

- [docs/flag-detection-mode-design.md](docs/flag-detection-mode-design.md)：Flag 检出模式设计、请求分类与导出格式
- [docs/model-profiles.md](docs/model-profiles.md)：`config/models.json` 字段、统一协议与模型接入流程
- [docs/deployment-roadmap.md](docs/deployment-roadmap.md)：跨环境部署改造方案与实施状态
- [docs/lab-candidates.md](docs/lab-candidates.md)：候选靶场清单与接入建议
- [labs/README.md](labs/README.md)：十一个靶场的入口覆盖与维护说明

`docs/` 中其余 `*-design.md` 与 `truth-judgment-review-and-hardening.md` 为早期真值/基线模式的历史设计文档，仅供背景参考。

## 使用边界与安全

- 本项目仅用于自有靶场和获得授权的检测评测环境；禁止对未授权目标发起攻击。
- 不要把 `.env`、`artex/.env`、`~/.artex-advloop/credentials.json` 或任何 LLM/API 密钥提交到仓库或发送到外部服务。
- 本地靶场的 flag 由平台按实验自动生成并注入（格式 `FLAG{16位十六进制}`），每次注入会覆盖/更新上一次写入的位置；远程靶场不生成也不注入 flag。flag 用于本地评测，不要用于真实环境；导出结果可能包含敏感报文，请自行妥善保管。
- 控制台、检测网关和 ARTEX 默认没有强制访问控制，仅应在可信网络中使用；远程靶场管理服务地址与凭据不要暴露到公网。
