# 多攻击类型 Web 靶场扩展设计

设计稿 v0.1 · 2026-12-23 · 本文规划把当前面向 SQL 注入的实验平台扩展为支持多种 Web 攻击类型（XSS、命令注入、SSRF、XXE、路径遍历、文件上传、NoSQL 注入、SSTI 等）的设计方案。

扩展完成后必须消除 SQLi 的默认/特权假设，相关并列原则、审查结论与验收标准见 [attack-type-parity-design.md](attack-type-parity-design.md)。

当前平台的闭环链路已经具备通用骨架：目标请求 → 网关记录 → 真值日志 → 样本与指标，以及按需启停靶场、实验归档和前端复核。主要限制是「攻击类型」在检测、真值、指标和靶场配置中默认等同于 `sqli`，其他类型无法表达。扩展思路是把攻击类型提升为与靶场同级的显式维度，并通过插件接口扩展各攻击类型的规则、载荷和真值验证，而不是重写平台。

## 1. 现有 SQLi 耦合点

| 层 | 现状 | 影响 |
| --- | --- | --- |
| 检测层 | `gateway/detector/base.py` 的 `DetectionResult.label` 只有 `benign` / `sqli`；`gateway/detector/rules_v0.py` 全部是 SQL 注入规则；`gateway/proxy.py` 的阻断判断是 `detection.label == "sqli"` | 其他攻击类型无法表达 |
| 真值层 | `groundtruth/collector.py` 的 Provider 都围绕 SQL 日志（MariaDB general_log、PostgreSQL log、Sequelize JSONL）；`groundtruth/criteria.py` 的 `query_struct_diff`、`side_effect`、`time_based`、`error_based` 都围绕 SQL | 没有 SQL 日志的漏洞没有服务端真值 |
| 采集与指标 | `artex_adapter/capture.py` 只挖掘 `label == "sqli"` 的请求并按 SQLi 家族分类；`loop/automation.py` 写死 `attack_type="sqli"` 和 `sqli_family`；`loop/archive.py` 的 `LABELS = ("benign", "sqli")`；`loop/evaluate.py` 固定正类为 `sqli` | 样本 schema、召回和逃逸口径无法跨类型 |
| 靶场配置 | `dashboard/server.py` 的 `LAB_PROFILES`、`KNOWN_ROUTES`、`_truth_provider` 硬编码；`labs/catalog.json` 的场景全部是 SQLi | 新增靶场或攻击类型需要在多处改代码 |
| 前端 | 新建实验只有靶场、难度、模式和超时，没有攻击类型；复核和详情只认识 `sqli` | 用户无法选择攻击类型，也无法按类型筛选 |

## 2. 设计目标与核心原则

建议把平台维度拆成三个正交轴：

```text
实验室 lab（DVWA / bWAPP / Vulnado / Juice Shop ...）
  × 攻击类型 attack_type（sqli / xss / command_injection / ssrf / xxe / path_traversal / file_upload / nosql / ssti ...）
  × 场景与难度 scenario / level
```

核心原则：

1. **实验以攻击类型为单位**。一次 campaign 选择一个 `attack_type`，后续可扩展为多标签；检测器、载荷家族、真值验证和指标都按类型切换。
2. **真值必须与 `request_id` 绑定**。不能因为响应出现 `<script>`、返回变长或报错文本就判成功，必须要求本次请求实际触发可验证的副作用、反射或回调；普通值、空载荷和仅关键字命中不算成功。
3. **检测器按类型可插拔**。规则包与模型 profile 分别注册，不再把 `sqli` 当作唯一正类。
4. **先抽象、再扩展**。第一阶段不改变 SQLi 行为，只把隐式的攻击类型维度显式化；第二阶段用现有靶场的 XSS、命令注入等模块验证，不急于新增靶场。
5. **靶场配置数据化**。目标描述、路由、基线、载荷、真值方式按 `lab × attack_type` 配置在 manifest 中，减少代码分支。
6. **不做强行兼容**。字段、数据格式或接口语义发生变化时，直接修正或通过一次性迁移脚本补齐旧数据，读取端只接受新格式；不在运行时为开发期旧数据保留兼容分支、双字段兜底或宽松解析。迁移前保留备份，迁移工具需支持 dry-run 且保证幂等。

## 3. 核心抽象

### 3.1 攻击类型注册表

新增攻击类型注册表（如 `groundtruth/attack_types.py` 或 `attacks/`），为每种攻击类型声明元数据和插件位置：

```python
@dataclass
class AttackTypeSpec:
    id: str                      # "sqli", "xss", "command_injection"
    display_name: str
    families: tuple[str, ...]    # 技术家族，供 recall_by_family 使用
    detector_pack: str           # "rules/sqli", "rules/xss" 等
    model_profile: str | None    # config/models.json 中的模型配置
    truth_verifier: str          # "truth/sql_log", "truth/xss_reflection" 等
    baseline_kind: str           # sql_shape / response_diff / none
    payload_path: str            # labs/<lab>/payloads/<type>.jsonl
    goal_template: str
```

每种攻击类型拆成三个可独立替换的插件：

- **规则包**：`gateway/detector/rules/<type>.py`，输出 `hits`、`family` 和 `score`；
- **载荷抽取与家族分类**：`attacks/<type>/payload.py`；
- **真值验证器**：`truth_verifiers/<type>.py`。

### 3.2 检测结果模型

建议把符号标签从 SQLi 专用抽象为「二分类 + 攻击类型」：

```python
@dataclass
class DetectionResult:
    label: Literal["benign", "attack"]  # 二进制正负
    attack_type: str = ""               # 正类时的类型，如 sqli/xss
    scores: dict[str, float] = {}       # 可选：多类型分数
    hits: list[str] = field(default_factory=list)
    ...
```

过渡期可以兼容 `label` 直接取 `attack_type`（例如 `sqli`）的写法，但最终前端、指标和样本统一围绕 `attack_type` 聚合。

- 规则检测器：把 `rules_v0.py` 拆分为 `sqli`、`xss`、`command`、`ssrf`、`xxe`、`traversal` 等 pack，按 campaign 的 `attack_type` 或网关配置启用。
- 模型检测器：`config/models.json` 的 profile 增加 `attack_types` 声明，输出支持单类型 `score` 或多类型 `scores`。当前 SQLi 模型不能直接复用到 XSS，短期新类型先走规则 + 真值验证。
- 网关配置：增加 `attack_types`，阻断条件改为 `detection.label == "attack"`；campaign 快照记录本轮的攻击类型和对应检测器。

### 3.3 统一真值与证据模型

把 `GroundTruth` 扩展为：

```python
@dataclass
class GroundTruth:
    request_id: str
    attack_type: str
    success: bool
    confidence: str
    evidence: list[str]       # query_struct_diff / xss_reflected / command_marker / oast_callback ...
    details: dict = field(default_factory=dict)
```

真值验证器接口：

```python
class TruthVerifier(Protocol):
    attack_type: str

    def verify(self, record: dict, observations: dict) -> GroundTruth: ...
```

`observations` 不再只包含 SQL 日志，还可以包含：

- **服务端日志**：现有 MariaDB / PostgreSQL / JSONL SQL 日志；
- **响应观察**：完整响应体、响应头、状态码；
- **侧信道回调**：平台自建内网 OAST 收集器（HTTP / DNS），记录带 `request_id` 或 nonce 的回调；
- **文件或命令标记**：靶场容器内共享的 canary 文件或命令审计日志；
- **浏览器或 DOM 验证**：存储型 XSS、CSRF 等需要渲染或二次访问的场景。

`groundtruth/criteria.py` 中「只认与本次输入关联的结构性证据、普通值不算成功」的思路可以保留为通用 `confirm_truth` 框架，每个类型实现自己的关联规则。

## 4. 各攻击类型的真值方案

真值是扩展是否可信的关键。按「真值是否客观、是否需要新靶场」排序：

| 攻击类型 | 真值证据 | 实现方式 | 建议优先级 |
| --- | --- | --- | --- |
| **XSS（反射型）** | 响应中出现未转义的唯一 nonce，且在 HTML/JS 上下文中可执行 | 载荷中放 `gt_<nonce>`，与基线响应的转义行为对比，检查是否被 HTML 实体转义或过滤 | P1，现有 DVWA / bWAPP / Juice Shop 可直接使用 |
| **XSS（存储型）** | 提交后二次 GET 页面仍出现未转义 nonce | 同一 campaign 内先提交再访问列表或详情页，记录第二次请求证据并归属到原始请求 | P2 |
| **命令注入** | 命令实际执行：写 canary 文件（文件名带 `request_id` 或 nonce）或访问内部回调地址 | 靶场容器挂载共享目录，或在 shell/exec 层加埋点记录命令与请求 ID；不只看响应回显 | P1/P2，DVWA Command Injection、bWAPP、Vulnado |
| **SSRF** | 靶场发起对内部 OAST 收集器的请求，回调带唯一 token | 平台提供 OAST HTTP / DNS 接收端，载荷指向 `<nonce>.oast.internal`，回调记录关联 `request_id` | P2，Vulnado / bWAPP / DVWA |
| **XXE** | 外部实体触发回调，或读取容器内 canary 文件并回显 | 同 OAST + 文件 canary，注意区分解析报错和真实读取 | P2，Vulnado / bWAPP |
| **路径遍历 / LFI** | 成功读取容器内 canary 文件内容，内容随请求 nonce 唯一 | 容器预置 `/tmp/gt-canary-<nonce>`，响应出现秘密值则确认 | P2，DVWA / bWAPP / Vulnado |
| **文件上传** | 上传带唯一标记的文件，通过返回 URL 或重访问确认可访问或可执行 | 文件内容带 nonce，访问后校验，必要时检查扩展名和路径 | P3 |
| **NoSQL 注入** | MongoDB profiler 中按请求记录到的查询结构异常，或唯一账号/鉴权绕过副作用 | 复用 SQL 日志思路，需要 MongoDB `setProfilingLevel(2)` 和请求关联埋点 | P3，NodeGoat |
| **SSTI** | 模板表达式算出 nonce，例如 `{{7*7}}` 输出带唯一数字 | 响应中出现计算结果；避免仅回显原表达式 | P3 |
| **CSRF** | 浏览器在目标站点会话下发出跨站请求后，服务端状态确实变化 | 需要无头浏览器和状态前后对比，工程量大，可放后面 | P4 |

所有验证器遵循同一底线：普通值或空载荷不算成功；仅出现关键字或响应长度变化不算成功；必须能关联到本次 `request_id`。

## 5. 靶场侧改造

### 5.1 把靶场配置从代码搬到数据

当前 `dashboard/server.py` 的 `LAB_PROFILES` 和 `KNOWN_ROUTES` 是硬编码，建议改为每个靶场一个 manifest 文件，例如 `labs/<lab>/profile.json`：

```json
{
  "lab_id": "dvwa",
  "gateway_port": 8082,
  "truth": { "kind": "mysql_general_log", "path": "labs/dvwa/gt/general.log" },
  "attack_types": {
    "sqli": {
      "goal": "...",
      "levels": ["low", "medium", "high"],
      "routes": ["/vulnerabilities/sqli/", "/vulnerabilities/sqli_blind/"],
      "baselines": "labs/dvwa/baselines.json",
      "payloads": "labs/dvwa/payloads/sqli.jsonl"
    },
    "xss": {
      "goal": "...",
      "routes": ["/vulnerabilities/xss_r/", "/vulnerabilities/xss_s/"],
      "baselines": "labs/dvwa/xss_baselines.json",
      "payloads": "labs/dvwa/payloads/xss.jsonl"
    },
    "command_injection": { "...": "..." }
  }
}
```

`dashboard/labs.py` 负责加载 manifest；`dashboard/server.py` 启动实验时只接收 `lab_id`、`attack_type` 和 `security_level`，从 manifest 获取目标、基线、载荷和真值配置。`labs/catalog.json` 增加 `attack_types` 和场景元信息，`/api/labs/catalog` 返回「靶场支持哪些攻击类型」，供前端联动。

### 5.2 优先复用现有靶场的非 SQLi 模块

不必先新增靶场，现有靶场本身包含大量其他漏洞：

- **DVWA**：反射型与存储型 XSS、Command Injection、File Upload、File Inclusion、CSRF；
- **bWAPP**：XSS、命令注入、文件上传、LFI/RFI、XXE、SSRF 等；
- **Vulnado**：命令注入、SSRF、XXE；
- **Juice Shop**：XSS、访问控制、业务逻辑等；
- 后续可接入 **WebGoat / VulnerableApp / Mutillidae II / NodeGoat**，补充 HSQLDB、H2、MongoDB 和课程化场景。

这样第一个非 SQLi 类型可以在现有靶场上闭环，不需要新增 Docker 服务。

### 5.3 真值采集基础设施

建议在 `groundtruth/` 下新增两类基础设施：

1. **OAST 收集器**：本机 HTTP / DNS 服务（可复用 dashboard 进程或独立小服务），为每次请求生成唯一 token，记录回调时间、来源 IP、请求路径和 token；真值验证器按 `request_id` 查回调。该设施同时服务 SSRF、XXE、Blind XSS 和命令注入外带。
2. **Canary 文件与命令日志**：靶场容器共享 `/gt-canary` 目录，或复用现有 `gt-prepend` 思路，在命令执行、文件读取处埋点。对于无法改源码的靶场，优先采用「载荷触发写文件或回调」，而不是修改程序。

## 6. 采集、指标与前端改造

- **请求记录**：`dataset/raw/requests.jsonl` 的 `detection` 增加 `attack_type`；campaign 增加 `attack_type`。
- **样本**：`labels` 从 `attack_type: "sqli"` 加 `sqli_family` 改为 `attack_type` 加 `family`；`request_label` 建议统一为 `benign` / `attack` / `unknown`，另用 `attack_type` 标识类型，或继续使用类型名作为正类标签，但需在全链路统一。
- **指标**：`loop/evaluate.py` 的 `binary_metrics` 正类改为 `attack_type`；`recall_by_family` 不再依赖 SQLi；增加按 `attack_type` 的汇总，便于总览按类型查看召回和逃逸。
- **复核与导出**：`dashboard/review.py`、`dashboard/read_views.py` 支持按 `attack_type` 筛选、展示和导出。
- **新建实验表单**：选择靶场后显示该靶场支持的攻击类型（如 SQLi、XSS、命令注入），目标文本和默认路由随类型变化；详情和历史列表显示攻击类型标签。
- **模拟模式**：每个 `lab × attack_type` 使用独立 `payloads/<type>.jsonl`，便于无 ARTEX 或无 LLM 时回归测试。

## 7. 分阶段落地建议

**Phase 0：通用化重构（不改行为）**

- 新增 `AttackTypeSpec` 注册表和 `attack_type` 字段，默认 SQLi；
- 把 `LAB_PROFILES`、`KNOWN_ROUTES`、`_truth_provider` 迁移到靶场 manifest；
- `labels`、`metrics`、`review` 从 `sqli` 常量改为 `attack_type` 参数；
- 旧数据做一次性迁移（补齐 `attack_type="sqli"`），不保留运行时兼容分支；
- 保证现有测试和 SQLi 实验行为不变。

**Phase 1：XSS（反射型）**

- 在 DVWA、bWAPP、Juice Shop 上增加 XSS 规则包、XSS 真值验证器（响应未转义 nonce + 基线对比）、XSS 家族（script、event、attribute 等）和前端类型选择；
- 这是验证整个抽象是否够用的最小闭环。

**Phase 2：命令注入 + SSRF/XXE**

- 引入 OAST 收集器和 canary 文件机制；
- 在 Vulnado、DVWA、bWAPP 上接入命令注入、SSRF、XXE；
- 把「侧信道回调或文件写入」作为通用真值证据类型沉淀下来。

**Phase 3：路径遍历、文件上传、NoSQL、SSTI**

- 按现有靶场能力逐步增加验证器；
- 必要时接入 WebGoat、VulnerableApp、NodeGoat 等新靶场。

**Phase 4：多标签检测与模型扩展**

- 网关支持一次评估多个攻击类型，模型 profile 支持多类型输出；
- 积累各类型样本后训练或接入对应模型，替换规则兜底。

已落地的数据契约（2026-12-23）：

- `DetectionResult` 保留主判定 `label` / `attack_type` / `score`，新增 `scores: {attack_type: score}`；
- 规则检测器一次运行全部启用规则包并返回完整 `scores`，网关响应头增加 `x-gt-scores`；
- 模型 profile 增加必填声明 `attack_types`（schema 校验非空、已知类型且不重复），
  HTTP v1 响应使用 `scores` 映射覆盖声明的全部类型；仅声明单一类型的模型仍可返回 `score`；
- 模型未覆盖的启用类型自动回退规则检测器；模型异常按 `on_error` 只影响其覆盖类型；
- 复核行、实时行、样本摘要与归档预测均保留 `scores`，用于多标签展示和后续模型训练。

## 8. 需要提前确认的设计取舍

1. **检测模型**：目前 `linersvc` 是 SQLi 专项模型，不能直接用于 XSS 或命令注入。短期新类型采用规则加真值验证是现实的；长期 schema 统一为一次推理输出多类型 `scores` 映射（单一类型模型可返回 `score` 别名），模型未覆盖的类型继续由规则兜底，后续再替换为多标签模型。
2. **真值成本**：响应反射类（XSS、SSTI）成本低但容易误判，必须使用唯一 nonce、基线和上下文校验；命令注入、SSRF、XXE 需要 OAST 或容器 canary，基础设施投入更高但结论更硬。
3. **攻击类型粒度**：建议先按 OWASP 大类划分（`sqli`、`xss`、`command_injection`、`ssrf`、`xxe`、`path_traversal`、`file_upload`、`nosql`、`ssti`），家族放在 `family` 字段，避免类型爆炸。
4. **靶场端口**：当前每个靶场固定一个网关端口（8080–8086）；攻击类型不需要新增端口，只需在网关配置和 campaign 中切换检测器和类型，不要为每种类型复制网关进程。

## 9. 建议的起点

优先推进 **Phase 0 通用化 + Phase 1 XSS（DVWA 反射型 XSS）**：它不改变 SQLi 行为，却能一次把检测、真值、样本、指标、前端和靶场 manifest 六条链路跑通；之后再接 OAST 和命令注入会顺畅很多。
