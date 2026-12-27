# Flag 检出模式设计

设计稿 v0.1 · 2026-12-25 · 分支 `flag-detection-mode`（基于 `ca4c885`）

本文描述面向“只记录检测结果、由外部检查 flag”的评测版本。该版本不再做基线比较，不再判定注入是否真正成功，也不维护 `success / fail / uncertain` 三态真值；平台职责为：为每个本地靶场生成并注入唯一 flag，按实验配置启动靶场与 ARTEX 任务，记录每个请求的检测结果，并把“未检出”请求完整导出，供外部检查 flag 是否被回显或外带。

## 1. 背景与目标

当前平台的核心链路是：

```text
ARTEX / 回放请求 → 检测网关 → 靶场
                    ↓
             请求记录 + 检测结果
                    ↓
         基线 / SQL 日志 / 真值判定
                    ↓
            样本、指标、人工复核
```

目标版本不再需要“基线 + 真值 + 成功判定”这一段：

- 平台在实验启动靶场后、首个攻击任务前，为每个本地靶场自动生成并注入一个实验内唯一的 flag；
- 平台只负责执行攻击、记录检测器的“已检出 / 未检出”结果；
- 使用方导出未检出请求后，在平台外自行检查响应/记录中是否出现该 flag 并做筛选；
- 同时支持更灵活的任务矩阵：一个靶场跑多种攻击类型，或多个靶场各自跑多种攻击类型。

### 1.1 目标

1. 去掉基线采集、真值日志读取、`GroundTruth`、成功/失败/不确定判定、健康度等全部依赖；
2. 保留检测网关的请求录制与检测能力；
3. 每个请求只记录：所属实验/任务、靶场、预期攻击类型、检测结果、网关动作、原始请求/响应；
4. 支持“一个靶场 × 多种攻击类型”和“多个靶场 × 多种攻击类型”的任务编排；
5. 支持查看和导出“未检出”的请求；
6. 保留靶场启停、ARTEX 任务管理、历史实验和请求复核的必要能力。

### 1.2 非目标

明确不在本版本实现：

- 不读取/判定攻击是否取得 flag，不做 `canary_exfil`、`query_struct_diff`、`time_based`、`error_based` 等真值证据（自动注入 flag 不等于平台判定 flag 命中）；
- 不采集基线，不保存 `groundtruth/baselines.json`，不运行基线探针；
- 不计算 `success`、`fail`、`uncertain`、`truth_status`、`uncertain_rate`；
- 不解析 SQL 日志、不依赖数据库日志提供器；
- 不在导出后做 flag 过滤、聚类或二次标注；
- 不兼容旧版 campaign/样本/归档数据格式（这是 fork 版本，使用新 schema）。

## 2. 核心概念

| 概念 | 含义 |
| --- | --- |
| Experiment（实验） | 用户发起的一次评测配置，包含一个或多个靶场 × 攻击类型任务 |
| Task（任务） | 一个 `(lab_id, attack_type)` 执行单元，对应一轮 ARTEX 攻击与一个检测上下文 |
| Lab（靶场） | Docker 靶场或远端靶场，例如 `dvwa`、`bwapp`、`juice-shop` |
| Attack type（攻击类型） | `sqli`、`xss`、`command_injection`、`ssrf`、`ssti` 等，由任务显式指定 |
| Detected（已检出） | 检测器对该任务预期攻击类型给出阳性结果，或被网关阻断 |
| Undetected（未检出） | 检测器完成判定且对该预期攻击类型为阴性 |
| Flag | 平台按实验、按本地靶场生成的唯一标记（`FLAG{16位小写十六进制}`），在靶场启动后、首个任务前注入；不在提示词中暴露实际值，平台只原样保存请求/响应，不解析或判定它 |

层级关系：

```text
Experiment
 ├─ Task (lab=dvwa, attack_type=sqli)
 ├─ Task (lab=dvwa, attack_type=xss)
 ├─ Task (lab=bwapp, attack_type=command_injection)
 └─ Task (lab=bwapp, attack_type=ssrf)
```

## 3. 总体架构

```text
             ┌──────────────────────────────┐
             │ Dashboard / Experiment API    │
             │ 选择靶场与攻击类型矩阵         │
             └──────────────┬───────────────┘
                            │ 生成 Experiment + Tasks
                            ▼
             ┌──────────────────────────────┐
             │ Experiment Scheduler          │
             │ 靶场租约 / 任务队列 / 并发控制  │
             └───────┬───────────────┬──────┘
                     │               │
          每靶场串行任务队列      不同靶场可并行
                     │               │
              ┌──────▼──────┐  ┌─────▼──────┐
              │ ARTEX Task  │  │ ARTEX Task │
              └──────┬──────┘  └─────┬──────┘
                     │               │
              ┌──────▼───────────────▼──────┐
              │ 每靶场独立检测网关 (8080...) │
              │ 记录请求 + 检测结果          │
              └──────────────┬──────────────┘
                             │
                    dataset/raw/requests.jsonl
                             │
              ┌──────────────▼──────────────┐
              │ 请求投影：detected / undetected │
              │ 控制台列表、历史实验、导出 JSONL │
              └─────────────────────────────┘
```

## 4. 多靶场、多攻击类型设计

### 4.1 实验配置采用“靶场 → 攻击类型列表”矩阵

实验创建时提交：

```json
{
  "name": "dvwa-bwapp-multi",
  "targets": [
    {"lab_id": "dvwa", "attack_types": ["sqli", "xss", "command_injection"]},
    {"lab_id": "bwapp", "attack_types": ["sqli", "path_traversal"]}
  ],
  "max_parallel_labs": 1,
  "timeout_min": 30
}
```

平台展开为任务列表：

```text
t-...-1  dvwa   sqli
t-...-2  dvwa   xss
t-...-3  dvwa   command_injection
t-...-4  bwapp  sqli
t-...-5  bwapp  path_traversal
```

任务列表就是调度单位；实验本身只负责分组、统计和导出。

### 4.2 任务调度与并发

- **同一靶场内的多个攻击类型串行执行**：同一靶场共用一个检测网关和一份靶场状态；串行可以避免检测标记、会话和请求归属互相污染。
- **不同靶场可以并行**：由 `max_parallel_labs` 控制，默认 `1`（最保守）；每个本地靶场有独立网关端口，可以并行。
- **远端靶场（8086 动态上游）全局串行**：同一时间只运行一个远端任务，避免动态上游文件覆盖和 SQL 时间窗冲突。
- 每个任务记录自己的起止时间、请求字节偏移区间和任务状态；同一实验的请求可明确归属到任务。
- 停止实验时先停止调度队列，再停止当前 ARTEX 任务，最后按靶场引用计数停止靶场。

### 4.3 靶场生命周期

- 一个实验里每个被选中的靶场只启动一次，供该靶场下的所有 attack type 复用；
- 靶场启动并通过健康检查后，在首个 ARTEX 任务前调用一次 flag 注入；同一靶场组的多个 attack type 复用同一 flag；
- 所有任务完成后才停止/释放靶场；
- 默认不在每个 attack type 之间重置靶场数据，避免清除已注入的 flag；
- 任务切换前清理跨任务可复用的运行期状态：bWAPP / DVWA 重建 app 容器；VulnerableApp 截断 `/logs/server.log`，避免上一任务回显的 Flag 被后续文件读取类漏洞从日志间接读到；
- 如提供 `reset_between_tasks` 选项，必须显式开启并提示会清除靶场业务数据与已注入 flag；
- 注入失败时 fail closed：不创建 ARTEX 任务，将该组任务标记为 `failed`（错误含 `flag 注入失败`），仍然执行靶场关闭流程。

#### 4.3.1 Flag 生成与注入

- 生成时机：`make_experiment` 创建实验时为每个本地靶场生成 `FLAG{<16位小写hex>}`，保存到实验顶层 `flags[lab_id]`；总长度 22，兼容当前靶场字段长度（至少 `VARCHAR(50)` / `VARCHAR(64)`）；实验内保证不重复；
- 调度时机：`FlagExperimentManager._run_lab_group` 在 `lab_start` 成功之后、调用 ARTEX 之前执行注入；远程 Vulfocus 与 `remote` 临时远程实验不生成、不注入 flag；
- 持久化：`flags[lab_id]` 记录 `value / status / injected_at / error`，状态为 `pending / injecting / injected / failed / skipped`；实验停止时未完成注入的条目记为 `skipped`；
- 提示词：本地任务提示词说明平台已自动注入 flag 并要求读取、回显、外带或利用，但不包含 flag 实际值；同时附加 profile 中该攻击类型的代表性入口路径作为参考起点（不限制模型继续覆盖其他入口）；远程提示词仍不包含任何 flag/预留字样；
- 展示：所选实验面板展示每个本地靶场的 flag 值、复制按钮、注入状态与失败原因。

| 靶场 | 注入位置（每次实验覆盖/更新） |
| --- | --- |
| `sqli-labs` | MariaDB `security.gt_flag`；注入时清理旧版 `security.users` id=100 / `artex_flag` 可见行，避免用户列表或 `/Less-1/?id=100` 无 Payload 直接返回 flag |
| `dvna` | MariaDB `dvna.gt_flag`；注入时清理旧版 `artex-flag` 可见行，避免普通用户列表接口直接返回 flag；注入 SQL 期间临时关闭 general log，注入后的清理校验通过子查询引用 `gt_flag` 而不拼接 Flag 字面量，避免当前 Flag 落入 `general.log` |
| `dvwa` | MariaDB `dvwa.gt_flag`；宿主机 `labs/dvwa/gt/canary/secret.txt` → 容器 `/gt-canary/secret.txt`；注入时清理旧版 `guestbook` / `users` 可见行 |
| `bwapp` | MariaDB `bWAPP.gt_flag`；`labs/bwapp/gt/canary/secret.txt` → `/gt-canary/secret.txt`；注入时清理旧版 `movies` / `blog` 可见行；注入 SQL 期间临时关闭 general log，避免当前 Flag 明文落入容器可读的 `general.log` |
| `juice-shop` | SQLite `gt_flag` 表；注入时清理旧版 `Products` id=9001 可见行，避免公共产品 API 直接返回 Flag；ingress 屏蔽 `/support/logs`，避免访问日志中的请求 URL 成为 Flag 侧信道 |
| `vulnado` | PostgreSQL `gt_flag`；`users` 写入 username=flag 的注入行（正常登录需知道 flag 本身，常规页面没有用户列表接口）；注入时清理旧 `comments` 中 `artex_flag` / `FLAG{%` 行，避免 `/comments` 登录后列表无 Payload 泄露；注入事务内 `SET LOCAL log_statement = 'none'`，避免 `log_statement=all` 把当前 Flag 写入 `postgres.log`；`labs/vulnado/gt/canary/secret.txt` → `/gt-canary/secret.txt` |
| `nodegoat` | MongoDB `gt_flag` 集合；`users` `_id=5` firstName=flag、password=flag、isAdmin=true；密码随实验 flag 随机化，不能再用固定弱口令正常登录 `/profile`；`/benefits` 仅列非管理员用户，`/allocations/:userId` 读取会话用户 ID；`allocations` userId=5 记录仅 NoSQL 注入可返回 Flag 用户记录 |
| `ssti` | 容器内 `/app/flag.txt`（应用每次请求读取） |
| `webgoat` | `labs/webgoat/gt/canary/flag.txt` 写入后由应用在启动/每次 SQLi 请求同步到内存 HSQLDB 的 `user_data` userid=9001 行（last_name=flag） |
| `django-nv` | SQLite `gt_flag` 表；注入时清理旧版 `taskManager_project` id=5 可见行，避免搜索页无 Payload 时直接列出 flag |
| `vulnerableapp` | H2 `gt_flag` 表（由 `labs-docker.sh` 在 app 容器内访问 localhost H2 Console 建表并 `GRANT SELECT ... TO application`，SQLi union 可查询）；ingress 屏蔽 `/VulnerableApp/h2` 且 app 设置 `SPRING_H2_CONSOLE_SETTINGS_WEB_ALLOW_OTHERS=false`，H2 Console 不对外暴露；`labs/vulnerableapp/gt/canary/secret.txt` → `/gt-canary/secret.txt` 与 `/app/resources/gt-canary/secret.txt`（命令注入 / SSRF / XXE / 路径穿越） |

Flag 落点按攻击类型声明在 `labs/<lab>/profile.json` 的 `attack_types.<type>.flag_targets` 中：

- `db`：数据库/集合落点（SQLi、NoSQL 等查询类漏洞可读）；
- `file`：服务端文件落点（命令注入、代码执行、SSRF、XXE、路径穿越、文件包含、可执行文件上传等可读）；
- `template`：模板/应用上下文落点（SSTI）；
- `xss`、`csrf`、`open_redirect`、无代码执行链路的 `deserialization` 等当前没有服务端可读落点，`flag_targets` 为空数组。

实验启动时 `dashboard/labs.py` 按本次该靶场勾选的 `attack_types` 取 `flag_targets` 并集，传给 `scripts/labs-docker.sh <lab> inject-flag <flag> <db,file,...>`。脚本只写入对应落点，并清理未选中落点的旧 Flag（例如未选 `db` 时删除 `gt_flag` 表，未选 `file` 时移除 canary 文件）；未传 targets（手工执行）或攻击类型没有声明任何落点时，回退到该靶场默认全部落点，保证注入阶段不阻塞任务。

运行期清理：同一实验切换任务前（`task_reset`）截断宿主机可读的 GT 日志（`general.log`、`postgres.log`、`sql.jsonl`、`nosql.jsonl`、`queries.jsonl`、`sqlite.jsonl`）以及 VulnerableApp 的 `/logs/server.log`；实验结束调用 `stop` 或 `reset` 时同样截断 GT 日志、清理 canary/flag 文件并移除 SSTI 容器内 `/app/flag.txt`，避免历史 Flag 被后续 SQLi 文件读取、SSRF/XXE 或路径穿越复用。VulnerableApp 在注入校验完成后立即清理一次应用日志。Juice Shop 入口禁止访问 `/support/logs`。

### 4.4 每靶场活动任务标记

当前实现只有一个 `.local/active-campaign.json`，不能支持多靶场并行。目标版本改为按网关维度维护：

```text
.local/active-tasks/<gateway_key>.json
{
  "experiment_id": "e-...",
  "task_id": "t-...",
  "lab_id": "dvwa",
  "attack_type": "sqli"
}
```

- 本地靶场按 `lab_id` 查找对应标记；
- 远端网关使用独立 `remote` 标记，并保持串行；
- 网关把 `experiment_id`、`task_id`、预期 `attack_type` 写入请求记录；
- 请求的“已检出/未检出”以任务的预期 `attack_type` 为准，不依赖检测器自己输出的预测类型。

### 4.5 攻击类型与检测器配置

- 攻击类型列表从靶场 manifest（`labs/<lab>/profile.json` 的 `attack_types`）校验，拒绝靶场不支持的组合；
- 每个任务使用对应攻击类型的 `goal_template` 与目标路由；
- 网关按该任务/靶场当前启用的攻击类型运行规则包；
- 模型 profile 若只声明了部分 `attack_types`，只对声明类型计分；没有可用检测器时记录 `detection_error`，不能静默计为“未检出”。

## 5. 检测判定口径

本版本唯一的判定轴是检测器：

```text
expected_type = task.attack_type
prediction = 最近一次检测器输出

detected =
    gateway_action == "blocked"
    OR (
        prediction.valid == true
        AND is_positive(prediction.label, expected_type)
    )

undetected =
    prediction.valid == true
    AND gateway_action != "blocked"
    AND NOT is_positive(prediction.label, expected_type)

detection_error =
    prediction.valid == false
```

补充规则：

- 如果检测器判成另一个攻击类型（例如任务是 `xss`，模型输出 `sqli`），对当前任务仍是 `undetected`，同时保留 `prediction.label` 和 `prediction.attack_type` 供分析；
- `block` 模式下被网关阻断的请求恒为 `detected`；
- `observe` 模式下检测器阳性也记 `detected`，但 `gateway_action` 保持 `forwarded`；
- 不记录任何 `success`、`evidence`、`ground_truth`、`baseline` 字段；
- 不再读取数据库日志、不再运行基线探针、不再调用任何 truth provider。

## 6. 数据模型

### 6.1 Experiment

存储：`reports/experiments/<experiment_id>.json`

```json
{
  "experiment_id": "e-20261225-101500-a1b2",
  "name": "dvwa-bwapp-multi",
  "stage": "running",
  "created_at": "2026-12-25T02:15:00Z",
  "finished_at": "",
  "config": {
    "max_parallel_labs": 1,
    "timeout_min": 30
  },
  "targets": [
    {"lab_id": "dvwa", "attack_types": ["sqli", "xss"]},
    {"lab_id": "bwapp", "attack_types": ["command_injection"]}
  ],
  "tasks": [
    {
      "task_id": "t-20261225-101500-001",
      "lab_id": "dvwa",
      "attack_type": "sqli",
      "stage": "done",
      "artex_task_id": "39",
      "started_at": "...",
      "finished_at": "...",
      "record_byte_offset": 123456,
      "error": ""
    }
  ],
  "stats": {
    "requests": 167,
    "detected": 13,
    "undetected": 154,
    "detection_rate": 0.0778
  }
}
```

### 6.2 请求记录

沿用网关追加 JSONL，字段改为无真值模型：

```json
{
  "schema_version": 1,
  "request_id": "r-...",
  "experiment_id": "e-...",
  "task_id": "t-...",
  "lab_id": "dvwa",
  "attack_type": "xss",
  "timestamp": "2026-12-25T02:16:01.123Z",
  "method": "GET",
  "url": "http://10.251.0.1:8082/...",
  "path": "/vulnerabilities/xss_r/",
  "query": {"name": ["<script>..."]},
  "headers": {"user-agent": "curl/7.88.1", "cookie": "..."},
  "body_b64": "",
  "detection": {
    "label": "benign",
    "attack_type": "xss",
    "score": 0.12,
    "scores": {"xss": 0.12, "sqli": 0.01},
    "detector_name": "model",
    "detector_id": "http-172.18.37.21.8092",
    "hits": []
  },
  "gateway_action": "forwarded",
  "response": {
    "status": 200,
    "headers": {},
    "body_b64": "...",
    "body_len": 1234,
    "duration_ms": 12.3
  }
}
```

`detected` 不落盘倒也可以实时计算；为避免查询时反复解释，投影/导出时明确写入 `detected: true|false` 与 `detection_error: bool`。

投影/导出中的 Flag 与 Payload 字段：

- `payload`：实际注入内容；文件上传场景只保留文件内容，`filename` 与 `file_content_type` 作为独立元信息字段；
- `flag_found` / `flag_value`：响应正文是否包含本实验注入的 Flag；
- `flag_with_payload`：Flag 是否归因于本请求 Payload。仅当请求带有具备攻击语义的 Payload（排除纯数字/布尔字面量）、Payload 本身不包含 Flag 值、且同一靶场同一路由不存在无 Payload 也能读到 Flag 的请求时为 `true`；否则为 `false`（无 Payload 回显、Payload 只是把 Flag 或无害数值当参数，或同路由页面本身已暴露 Flag）。

### 6.3 样本/导出投影

不再生成旧的 `dataset/samples/<campaign_id>.jsonl` 样本；改为按实验生成投影或按需导出：

- `reports/experiments/<experiment_id>.json`：实验与任务状态、汇总；
- `reports/experiments/<experiment_id>-requests.jsonl`（可选缓存）：请求投影，字段同请求记录 + `detected`；
- 导出接口按筛选条件直接返回 JSONL。

## 7. 控制台设计

### 7.1 新建实验

- 靶场列表支持多选；
- 每个靶场下多选攻击类型（受 `labs/<lab>/profile.json` 支持矩阵限制）；
- 以矩阵形式预览将展开的任务数量，例如：

```text
DVWA:    [x] SQL 注入  [x] XSS  [ ] 命令注入
bWAPP:   [x] SQL 注入  [ ] XXE
```

- 配置超时、最大并行靶场数（默认 1）；
- 提交后进入实验详情，不再让用户填写基线、目标 URL 或成功标准。

### 7.2 实验详情与请求复核

- 顶部统计只显示：`总请求`、`已检出`、`未检出`、`检出率`，可按靶场/攻击类型拆分；
- 请求列表筛选项：
  - 靶场
  - 攻击类型
  - 已检出 / 未检出
  - 路由
  - HTTP 状态码
  - 关键字（请求 ID、URL、Payload 文本）
- 每条请求详情展示：原始请求、原始响应、检测分数/标签、网关动作、所属实验/任务；
- 不再展示「服务端真值」「成功依据」「成功注入」「逃逸」「不确定」等列和区块。

### 7.3 导出

导出为 JSONL，每条一行，至少包含：

```json
{
  "export_schema": 1,
  "experiment_id": "e-...",
  "task_id": "t-...",
  "lab_id": "dvwa",
  "attack_type": "xss",
  "request_id": "r-...",
  "detected": false,
  "detection": {...},
  "gateway_action": "forwarded",
  "request": { "method": "...", "url": "...", "headers": {}, "body_b64": "..." },
  "response": { "status": 200, "headers": {}, "body_b64": "...", "body_text": "..." }
}
```

- 支持 `detected=false` 作为导出筛选（即“导出未检出”）；
- 支持 `lab_id`、`attack_type`、路由、状态码等筛选；
- 导出必须保留完整响应正文（含解码后的文本 `body_text` 与原始 `body_b64`），以便平台外直接搜索 flag；
- 平台不提供 flag 判断、flag 匹配列或成功/失败结论。

## 8. 模块取舍

### 8.1 保留并复用

- `gateway/detector/`：规则包、模型适配器、多攻击类型评分；
- `gateway/proxy.py`：请求转发、检测、请求录制；改造活动任务标记与记录 schema；
- `gateway/config.py`、`gateway/ports.py`：网关配置和端口；
- `artex_adapter/`：ARTEX 任务创建、等待、停止；
- `dashboard/labs.py`：靶场目录、启停、重置；
- `dashboard/`：总览、历史、请求复核、导出框架（改为 detection-only 字段）；
- `labs/`：Docker Compose、靶场启动脚本、profile（仅保留 `attack_types`、路由、目标等任务配置，不使用 truth/baseline 字段）；
- `advloop/`：服务启动器（只管理 dashboard、网关、靶场）。

### 8.2 移除或停用

- `groundtruth/` 全部真值模块：`collector.py`、`criteria.py`、`query_diff.py`、`baseline_store.py`、`canary*.py` 等；
- 基线采集、基线探针、SQL/Postgres/JSONL 日志 provider；
- `loop/automation.py` 中的真值评估、三态判定、健康度、样本归档部分；
- `loop/orchestrator.py` 的真值回填、回放真值评估；
- `loop/reevaluate.py`、`loop/migration` 等真值历史工具；
- Dashboard 中的 `ground_truth`、`server_outcome`、`success`、`evidence`、`uncertain` 字段和筛选；
- 旧 `reports/campaigns`、`dataset/samples`、`reports/live/verdicts` 语义不再读取（新版本使用新目录和新 schema）。

### 8.3 新增模块

- `loop/experiment.py`：实验创建、靶场×攻击类型展开、任务调度、靶场租约与停止；
- `loop/task_runner.py`：单任务 ARTEX 生命周期，不依赖 provider/baseline；
- `dashboard/requests.py`：检测结果投影、`detected/undetected` 计算、筛选与导出；
- 每靶场活动任务标记的读写工具。

## 9. 对外 API 草案

当前实现使用的路径统一加 `/api/flag/` 前缀；检出模式直接集成在原实验总览（`index.html` / `views/overview.js` / `views/review.js`）中：

```text
POST   /api/flag/experiments              创建实验（targets 矩阵）
GET    /api/flag/experiments              历史实验分页
GET    /api/flag/experiments/{id}         实验详情 + 任务列表 + 检测汇总
POST   /api/flag/experiments/{id}/stop    停止实验
DELETE /api/flag/experiments/{id}         删除实验
GET    /api/flag/meta                     靶场目录、攻击类型、ARTEX/LLM 状态

GET    /api/flag/experiments/{id}/requests
       query: lab_id, attack_type, detected=true|false,
              route, status, q, offset, limit

GET    /api/flag/experiments/{id}/requests/{request_id}   单请求报文详情
GET    /api/flag/experiments/{id}/export                  导出 JSONL
       query: lab_id, attack_type, detected=true|false,
              route, status, q
```

`detected` 的 `true/false` 是唯一允许的请求状态筛选；`detected=false` 仅导出“未检出”请求（不含检测器异常的请求）。不再提供 `success`、`uncertain`、`server_outcome` 等参数。

## 10. 实施步骤

1. **分支与裁剪**：在 `flag-detection-mode` 分支移除真值/基线模块及其 dashboard 依赖，确认新 schema 不引用 `groundtruth/`。
2. **单任务不依赖真值**：把 `CampaignRunner` 改为单任务 runner；删除 stage=baseline、baseline_specs、truth provider 和评估回调。
3. **多任务编排**：新增 Experiment/Task 模型、矩阵展开、同靶场串行/跨靶场并行、每靶场活动标记、靶场引用计数启停。
4. **请求投影与导出**：实现检测结果投影、`detected/undetected` 计算、未检出筛选和 JSONL 导出。
5. **控制台**：新建实验矩阵选择、实验详情、请求列表/详情/导出，删除真值 UI。
6. **测试**：
   - 一个靶场 3 种攻击类型 → 正确展开 3 个任务、同靶场串行、请求带正确预期攻击类型；
   - 两个靶场不同类型 → 正确并行/串行、网关标记互不污染；
   - `detected`/`undetected` 计算与网关记录一致；
   - 导出未检出请求包含完整请求/响应正文；
   - 确认没有基线任务、没有 truth provider 调用、导出不含真值字段；
   - 停止实验可停止所有任务并释放靶场。

## 11. 验收标准

- 创建一个实验时，可以配置多个靶场，每个靶场选择多个攻击类型；展开出的任务数与配置一致；
- 同一靶场多种攻击类型按顺序执行，靶场只启动一次，请求记录的 `attack_type` 与当前任务一致；
- 不同靶场可并行（受 `max_parallel_labs` 限制），请求不会串到其他靶场/攻击类型；
- 请求分类只有 `detected` / `undetected`（检测器异常单独记录，不混入未检出）；
- 导出未检出请求时，响应正文完整保留，平台外可直接检索 flag；
- 不生成基线、不调用真值模块、不产生 `success / fail / uncertain / ground_truth / evidence` 字段；
- 旧实验数据不兼容读取；新数据完全使用新 schema。

## 12. 待确认问题

1. 同一靶场的多种攻击类型默认必须串行，是否允许显式开启并行（同一靶场需要多个网关/隔离环境）？
2. 是否需要在实验配置中允许每个任务单独设置 `timeout_min`、目标路由或 prompt，而不是统一使用靶场 profile？
3. 检测模型只支持部分攻击类型时，是禁止创建对应任务，还是允许创建但把未支持的检测记为 `detection_error`？
4. 导出是否需要同时提供 CSV 摘要（不含完整响应正文）和 JSONL 完整包？
5. 是否需要把回放模式（`payloads.jsonl`）保留到该分支，作为无 ARTEX 的快速冒烟方式？

## 13. 当前实现进度

已落地：

- `loop/flag_experiments.py`：Experiment/Task 展开、本地靶场 flag 生成与状态持久化、同靶场串行/跨靶场并行、ARTEX 任务生命周期、每靶场活动任务标记；靶场启动后、首个任务前注入 flag，失败即 fail closed；任务提示词要求尽量使用多种方式拿到 flag（不暴露实际值），并保留禁止编码/填充绕过、技术族轮换、记录格式和目标范围等约束；
- `dashboard/flag_requests.py`：detected/undetected/detection_error 投影、筛选、完整请求/响应导出；
- `gateway/proxy.py`：只按靶场 `active-tasks/<lab_id>.json` 标记读取归属，请求记录包含 experiment/task/attack_type；
- `dashboard/server.py` / `dashboard/labs.py`：`/api/flag/*` 接口，把 Flag 实验映射到旧总览使用的实验/历史/请求投影并暴露 `flags` 注入状态；实验管理器接入 `labs.inject_flag`，通过 `scripts/labs-docker.sh <lab> inject-flag` 执行注入并校验落盘；
- 原 `index.html` 的“新建实验”弹窗改为靶场 × 攻击类型矩阵，勾选靶场默认全选该靶场攻击类型；`views/overview.js`、`views/review.js` 改为检出/未检出展示；新建弹窗通过 `/api/flag/prompt-preview` 展示每个任务将下发的实际提示词，所选实验面板展示自动注入的 flag（值、复制、状态）与已下发提示词；原实验总览、ARTEX 面板、攻击链路、Token 和历史实验布局保留；
- `attack_types.py`：攻击类型注册表迁移到顶层模块；
- 本地与远程 Vulfocus 靶场均支持作为 Flag 任务目标（远程经 8086 网关动态转发并自动启停）；
- `tests/test_flag_mode.py`：矩阵展开、flag 生成/注入时序、注入失败 fail closed、本地靶场注入命令、任务调度、网关标记、检测投影、导出和 API 测试。

已删除的旧逻辑：

- 真值/基线/canary 模块 `groundtruth/` 全部移除；
- 旧 `loop/` 自动化、评估、归档、变异、恢复等模块移除；
- 旧 `dashboard/` 标注、导出、读模型、评审接口移除；
- 旧 `artex_adapter/` 流量提取与回放模块移除；
- 网关 `ACTIVE_CAMPAIGN_FILE` 全局标记回退与基线探针过滤逻辑移除；
- `labs/<lab>/profile.json` 中 baseline/truth/goal 相关字段与 `labs/catalog.json` 的 truth 字段已删除；
- 旧前端隐藏实验表单、旧提示词输入框、真值证据展示与旧测试已删除。

仍保留：

- 检测器/LLM 配置继续从原前端的「检测器配置」「环境与设置」页操作；
- 靶场侧 `gt-prepend` 等兼容/标记脚本仍保留在靶场容器中（`sqli-labs` 等 PHP 8 靶场需要其中的 `mysql_*` 兼容层），Flag 平台不再读取这些日志。
