# ARTEX 对抗迭代环境

根目录按功能分区：

```
artex-advloop/
├─ artex/            # ARTEX 攻击框架部署（Docker Compose）
├─ labs/             # 靶场（SQLi-Labs、DVNA、DVWA 已接入）
├─ gateway/          # 检测网关（反向代理 + 归一化 + 规则/模型打分 + 录制）
├─ groundtruth/      # 真值：MySQL general log 解析、SQL 结构对比、canary
├─ artex_adapter/    # ARTEX 适配：API 客户端、流量提取、回放
├─ loop/             # 闭环编排、自动化 campaign、评估、变异
├─ dashboard/        # 可视化控制台（FastAPI + 静态前端）
├─ scripts/          # 靶场/dockerd 代理等一次性脚本
├─ tests/            # 单元测试
└─ docs/             # 设计文档
```

设计说明见 [docs/adversarial-loop-design.md](docs/adversarial-loop-design.md)。

## 1. 启动 ARTEX

Docker 引擎运行在 WSL 发行版 `DockerEngine` 中，命令需经 `wsl -d DockerEngine -e`：

```powershell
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

## 2. 靶场（WSL 原生）

Docker Hub 镜像层下载在本机长期 ~30KB/s，无法拉取靶场镜像，因此靶场以源码方式
运行在 WSL 里（PHP 8.3 / Node 18 + MariaDB 10.11）。

| 靶场 | 地址 | 启动 | 网关端口 |
| --- | --- | --- | --- |
| SQLi-Labs | http://localhost:18080 | `scripts/setup-sqli-labs-native.sh` | 8080 |
| DVNA | http://localhost:18082 | `scripts/setup-dvna-native.sh` | 8081 |
| DVWA | http://localhost:18081 | `scripts/setup-dvwa-native.sh low\|medium` | 8082 |

```powershell
wsl -d DockerEngine -e bash -lc "bash /mnt/c/Users/admin/Desktop/artex-advloop/scripts/setup-sqli-labs-native.sh"
wsl -d DockerEngine -e bash -lc "bash /mnt/c/Users/admin/Desktop/artex-advloop/scripts/setup-dvna-native.sh"
```

- 真值日志共用 `labs/sqli-labs/gt/general.log`，按 `@gt_req` 标记归属到请求。
- SQLi-Labs：`gt-prepend.php` 提供 `mysql_*` 兼容层与标记；
  DVNA：`gt-prepend.js` 包住 mysql2 的查询并标记；
  DVWA：改 `dvwaDatabaseConnect()` 一处加标记。
- 每个靶场一个网关端口，因为 ARTEX 用 IP 访问、Host 头无法选上游。
- 细节见 [labs/README.md](labs/README.md)。

## 3. 检测网关与闭环

```powershell
python -m venv .venv
.venv/Scripts/python.exe -m pip install -e ".[dev]"
.venv/Scripts/python.exe -m pytest -q
```

三个网关端口（8080/8081/8082）统一启动，默认 `block` 模式；观察模式用 `GATEWAY_MODE=observe`：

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
│  ├─ base.css       # 主题、侧栏、表单、表格等通用组件
│  └─ pages.css      # 请求链路 / 攻击过程 / 任务用量 / 报告
└─ js/
   ├─ app.js         # 启动、轮询、顶栏状态、注册页面
   ├─ core/          # api、store、router、dom、campaigns、exploration、toast
   └─ views/         # overview / graph / trace / tasks / reports / settings
```

页面按“实验总览 → 攻击过程 → 请求链路 → 任务与用量 → 评估报告 → 环境与设置”组织；
共享状态由 `core/store.js` 统一轮询，路由和页面渲染分别由 `core/router.js` 与 `views/*.js` 负责。
界面时间统一按北京时间（`Asia/Shanghai`，UTC+8）显示；归档文件仍保存 UTC ISO 时间，便于跨时区比较。

1. **连接 ARTEX**：控制台启动时会自动读取本机凭据并登录，界面不再要求输入密码。
   凭据保存在 `~/.artex-advloop/credentials.json`（权限尽量收紧），重启后自动复用。
   如果从未保存过，可先用环境变量 `ARTEX_PASSWORD` 启动一次，登录成功后会自动写入该文件。
2. **配置 LLM**：填 provider / 模型 / Base URL / API Key，保存后调 ARTEX 的 `/api/llm`；
   「测试」走 `/api/llm/test`，直接验证连通性。密钥只发给本机 ARTEX，不写入控制台文件。
3. **运行 Campaign**：
   - `真实`：控制台在 ARTEX 里创建任务（`POST /api/tasks`），轮询到终态，再把网关这轮新增的
     请求取出、逐条回真值、算指标。实际请求和 Payload 由 ARTEX 的 planner/worker 自主发出，
     控制台只负责创建任务、录制流量和读取数据库真值。需要先配好 LLM。
   - `模拟`：回放 `labs/sqli-labs/payloads.jsonl`，不依赖 LLM，用来验证闭环本身。
   点击「开始实验」后总览会自动切到新轮次，并锁定运行中的表单，避免误改当前配置。
   基线请求也由后端自动选择：优先用目标描述里写的 `/Less-N/`，否则用靶场默认接口；
   前端不再暴露基线路由，脚本调用 `POST /api/campaigns` 时仍可用 `path` 显式覆盖。
4. **靶场面板**：列出已注册靶场及其在线状态，可一键启动/关闭。
   三个靶场都走 WSL 原生脚本，不依赖 Docker 镜像：
   SQLi-Labs 用 `scripts/setup-sqli-labs-native.sh`，DVNA 用 `scripts/setup-dvna-native.sh`，
   DVWA 用 `scripts/setup-dvwa-native.sh low|medium`。
5. **看结果**：总览顶部可在最近 50 轮 campaign 之间切换（选项里带北京时间开始时间），下方统计、攻击家族、日志和历史都跟随所选轮次。
   「实验配置与状态」会显示开始时间、结束时间、耗时、状态、模式、靶场、目标、LLM 模型与思考等级、
   网关模式/地址、超时和 ARTEX 任务号。历史 Campaign 表同样列出状态、开始/结束时间和耗时。
   这些配置在 campaign 创建时写入 `reports/campaigns/<id>.json` 的 `config` 字段，之后改 LLM 或网关模式不会影响已有归档。
   请求表只保留**带有效 Payload 的请求**，并默认列出这一轮的全部此类请求。用
   「全部 / 未检出（绕过） / 已检出 / 已阻断 / 待标注 / 可评分 / 标识异常」一键筛选：
   「未检出（绕过）」是真值确认注入成功、但规则未检出的请求；「已检出」是规则判为 SQLi 的请求；
   「已阻断」是网关实际拦截的请求。搜索框可按实际 Payload、路径、request_id、SQLi 家族过滤。
   表格底部是页码分页：首页 / 上一页 / 下一页 / 末页、当前页码和总页数，默认每页 10 条，可选 10 / 20 / 50 / 100 条；
   翻页时保持筛选条件和搜索词，轮询更新时停留在当前页。
   样本表和「请求链路」页会显示实际攻击 Payload（如 `1' or 1=1`），点击请求可看完整链路。
   「规则逃逸」表示注入成功但规则未检出，它不等于「未被阻断」。是否阻断由网关模式决定：
   `observe` 只记录并放行，`block` 检出后返回 403 且请求不到靶场。被阻断的请求列为「不适用」，
   且真值显示「已阻断（未观测）」——它没有到达数据库，不能算作注入成功，也不能算作逃逸。
   当前模式看顶栏「网关」标签，具体动作看「请求链路」的网关模式 / 网关动作 / Server 是否收到。
6. **攻击过程**：读取 ARTEX 的 `/api/exploration/graph?task=<id>`，按 起点 / 目标 / 意图 / 事实 / 漏洞 / 提示
   渲染探索链路图，边上标注 派生 / 意图链 / 产出 / 证明。总览页内嵌了所选轮次的紧凑探索图，
   点击节点会在图下方展开该节点的摘要、证据 PoC 和原始 JSON，不会离开总览页；再点一次或「收起」即可关闭。
   需要大图时点右上角「完整视图 →」，进入「攻击过程」页并保留当前选中的节点。
   模拟回放轮次没有 ARTEX 任务，会提示选择真实攻击轮次。
7. **Token 用量**：「ARTEX 任务」页按任务汇总输入 / 输出 / 缓存读写，并按 worker 和会话拆分。
   首次打开已归档任务时会自动从 ARTEX 同步一次，快照保存在 `reports/token-usage/<campaign>.json`。

### 思考等级

LLM 卡片里的「思考等级」映射到 ARTEX 的 `reasoning_effort`：低 / 中（默认）/ 高 / 极高 / 最高，
另有独立的「思考开关」对应 `thinking_type`。两项都为空时不发送该字段。

### Base URL 约定

ARTEX 只在 BaseURL 后追加 `/chat/completions`，不会补 `/v1`。控制台对 openai 系 provider
自动补 `/v1`：填 `http://192.168.38.36` 实际保存为 `http://192.168.38.36/v1`。

实时状态来自 `GET /api/state`（含最近 50 轮 campaign），前端每 2.5 秒轮询。campaign 记录在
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
| `GATEWAY_ARTEX_TARGET` | 自动探测 | 覆盖下发给 ARTEX 的目标地址 |
| `GT_LOG_PATH` | `labs/sqli-labs/gt/general.log` | 真值日志 |
| `CONSOLE_PORT` | `8090` | 控制台端口 |

## 当前状态

已完成：ARTEX 部署；SQLi-Labs、DVNA、DVWA 三个靶场原生运行；请求级真值
（查询结构 diff + 响应耗时）；网关录制与判定；回放、评估、变异；闭环 pipeline；
ARTEX 任务自动化；浅色可视化控制台。

真实 campaign 已实测：ARTEX 用 `deepseek-flash`（思考等级中）在 SQLi-Labs 上跑过一轮
232 个网关请求、176 次攻击尝试、91 次阻断、85 次规则逃逸，规则 v0 召回约 51.7%。

未完成：canary 表；困难样本（evaded）的去重、分组和规则迭代流程；`general.log` 轮转。
DVWA 的 low/medium 会话由 setup 脚本生成，PHPSESSID 过期后需要重新生成再跑自动化 campaign。
注意真实流量的 precision 不可比：没有人工标注的 benign 语料时，检测器误报会表现为
"已正确拦截的攻击尝试"。
