# 攻击类型并列化设计

设计稿 v0.1 · 2026-12-24 · 本文固定平台的攻击类型并列原则与改造约束：所有攻击类型（`sqli`、`xss`、`command_injection`、`ssrf`、`xxe`、`path_traversal`、`file_upload`、`nosql`、`ssti`、`csrf`、`open_redirect`）必须处于同等地位，不再把 `sqli` 当作隐式默认类型或公共链路的兜底分支。

本文是 [multi-attack-platform-design.md](multi-attack-platform-design.md) 的后续约束文档：前者描述如何从 SQLi 扩展到多攻击类型，本文规定扩展完成后必须消除的 SQLi 特权/默认假设与验收标准。

## 1. 背景与问题

平台已经建立了攻击类型注册表 `groundtruth/attack_types.py`、规则包体系 `gateway/detector/rules/` 以及各类型的真值验证器 `groundtruth/truth_verifiers/`，但真正的运行链路仍保留着 SQLi 优先的历史设计：

- `DEFAULT_ATTACK_TYPE = "sqli"` 被公共模块用作缺省值，导致 SQLi 无需显式声明即可走通全链路；
- 真值基线持久化、归档字段、看板证据过滤、恢复与重评估工具、实验启动配置、前端默认值都围绕 SQLi 编写；
- `AttackTypeSpec` 的大部分元数据字段只做声明，没有被运行时消费；
- 真值提供器选择依赖 `dashboard/server.py` 中的长 `if/elif` 链，而非注册表；
- 历史字段 `sqli_family` 与 SQLi 专用归档字段继续在通用 schema 中传播。

由此产生的不对称不只是命名问题，而是会造成功能缺口：非 SQLi 基线不落盘、非 SQLi 证据在看板被过滤、部分攻击类型的家族分类缺失、新增或调整攻击类型必须修改服务端代码。

## 2. 核心原则

以下原则为强制约束，任何新增攻击类型或改造公共链路都必须遵守。

### 2.1 攻击类型是显式维度，不是默认值

- 每一条请求、样本、campaign、数据集记录、报告与 API 响应都必须带有明确的 `attack_type`。
- 公共链路不得在缺失 `attack_type` 时静默回退到 `"sqli"`。缺失或非法值应显式报错，或使用中性值 `"unknown"` 并由调用方补齐。
- `DEFAULT_ATTACK_TYPE` 只能用于以下场景：
  - CLI 演示命令的显式参数默认值（需在帮助文本中说明）；
  - 历史数据一次性迁移脚本的输入默认值。
- 运行时调度、真值判定、归档、看板、指标计算、网关配置不得依赖 `DEFAULT_ATTACK_TYPE` 决定行为。

### 2.2 注册表是唯一事实来源

`AttackTypeSpec` 声明的字段必须被运行时实际消费；不允许“注册表里有字段、代码里靠硬编码分派”。每种攻击类型至少声明：

| 字段 | 运行时用途 |
| --- | --- |
| `id` / `display_name` | 标识、展示、日志与 UI |
| `families` | 技术家族集合，供家族分类与 `recall_by_family` 使用 |
| `detector_pack` | 规则包注册与网关启用 |
| `model_profile` | 模型 profile 绑定与能力声明 |
| `truth_verifier` | 真值提供器工厂的注册键 |
| `baseline_kind` | 基线采集、持久化与比较策略 |
| `payload_path` | 靶场载荷文件默认路径模板 |
| `goal_template` | 默认实验目标生成 |
| `evidence_types` | 合法证据枚举 |
| `payload_locations` | 合法载荷位置枚举 |

新增字段时需同步更新注册表、校验测试和消费方；不得只加声明不加实现。

### 2.3 真值提供器与基线协议统一

所有攻击类型共享同一套真值提供器生命周期，差异只体现在具体验证策略上：

```python
class TruthProvider(Protocol):
    attack_type: str

    def capture_baseline_response(self, key: str, text: str, headers: dict, status: int | None) -> None: ...
    def capture_baseline(self, key: str, request_id: str, **kwargs) -> dict | None: ...
    def has_baseline(self, key: str) -> bool: ...
    def verdict(self, request_id: str, *, key: str, **kwargs) -> GroundTruth: ...
```

强制要求：

1. **基线持久化按攻击类型分区。** 所有类型的基线都能写入统一存储（如 `groundtruth/baselines/<attack_type>.json` 或 `baselines.json` 中按 `attack_type` 分区），支持加载、合并、原子写入与跨重启复用。
2. **基线内容由 `baseline_kind` 决定。** `sql_shape` 保存规范化 SQL 形状与耗时；`response_marker` 保存响应文本/头/状态摘要；`callback_token` 保存非密基线；`state_marker` 保存状态快照等。不同策略不共享同一个“字符串响应”强转。
3. **提供器由工厂创建。** 工厂按 `AttackTypeSpec.truth_verifier` 注册并实例化，`dashboard/server.py` 只负责传参，不再维护按类型递增的 `if/elif` 链。
4. **统一返回 `GroundTruth`。** `attack_type` 必填；`evidence` 必须是该类型声明的合法枚举；不得用空 evidence 表示成功。
5. **重评估按类型恢复基线。** `loop/reevaluate.py` 根据样本中的 `attack_type` 恢复对应基线，不再只识别 `baseline_sql`。

### 2.4 证据、位置与标签 schema 统一

- 证据枚举由注册表聚合生成，看板与评审不得维护只包含 SQLi 五种证据的硬编码白名单：

  ```python
  EVIDENCE = tuple(e for spec in ATTACK_TYPES.values() for e in spec.evidence_types)
  ```

- `PAYLOAD_LOCATIONS` 必须覆盖回放链路实际支持的全部位置：`query`、`body-form`、`body-json`、`body`、`header`、`cookie`、`xml`、`body-xml`、`file-upload` 等；新增位置时同步更新回放、归一化、摘要与前端。
- `labels.family` 是唯一规范字段。`sqli_family` 不再作为通用输出字段；读取旧数据时由一次性迁移脚本补齐，不在运行时保留双字段兜底。
- 归档报告只输出通用字段（`attack_outcomes`、`attack_confirmed`、`attack_success_rate` 等）。SQLi 专用字段如确需保留，必须由版本化 schema 或迁移工具处理，不得只在 `attack_type == "sqli"` 时条件写入。

### 2.5 靶场与攻击类型配置数据化

- `labs/<lab>/profile.json` 的 `attack_types.<type>` 是实验配置的唯一来源，至少包含：目标模板、路由提示、安全等级说明、基线规格、载荷文件、真值提供器键、允许的安全等级和网关元数据。
- `dashboard/server.py` 不得按 `attack_type` / `lab_id` 写大段 `if/elif`、`side_channel_defaults` 字典或 SQL 专用安全等级说明。缺失配置时应显式报错，而不是回退到 SQLi 默认参数表。
- 远程靶场支持矩阵由配置或能力声明决定；后端校验与前端选项读取同一份能力信息，不能分别硬编码“只支持 sqli”。
- 前端攻击类型列表、默认值、标签展示均由 `/api/meta` 或靶场能力接口驱动；不得在 JS 中写死 `"sqli"` 回退和 `label === "sqli"` 特判。

### 2.6 公共工具按类型泛化或明确隔离

- `loop/automation.py` 的 `_guess_family`、`_suspicion_score` 必须覆盖全部攻击类型，最终委托给各类型的家族分类器，不再用“几个类型特判 + SQLi 兜底”的结构。
- `loop/automation.py` 的基线日志摘要不得假定 `baseline_sql` 字段存在；应记录统一的基线结果摘要。
- `loop/recovery.py`、`loop/reevaluate.py`、`loop/request_baseline.py`、`loop/text_baseline.py`、`loop/cli.py` 中 SQLi 专用能力必须二选一：
  1. 泛化为多攻击类型实现；或
  2. 明确标注为 SQLi-only 工具，移出公共闭环并在文档/CLI 中说明。
- `artex_adapter/capture.py` 的 `classify_family` 和 `extract_payloads` 以 `attack_type` 为必填或显式参数，不默认 SQLi；模块说明不得写成仅 SQL 注入。
- 网关侧配置、`DetectionResult`、模型 profile 与规则包不得以 `"sqli"` 作为缺失值的默认攻击类型；`benign` 结果的 `attack_type` 应与当前启用/本轮攻击类型对齐或为中性值。

### 2.7 测试矩阵并列

每个攻击类型至少覆盖以下对称性测试，新增类型必须补全：

1. 基线采集 → 持久化 → 重载 → 判真一致；
2. 真值成功样本带合法证据，并在看板摘要/评审投影中保留证据与载荷位置；
3. 样本归档 → 导出 → 重评估闭环；
4. profile 声明 → 真值提供器工厂 → 基线规格解析；
5. 前端/API 可选项来自能力配置，不依赖 SQLi 特判；
6. 规则包与家族分类器对缺失值/未知类型显式报错。

## 3. 现状审查结论

以下为按上述原则审查现有代码得到的缺口清单，作为改造输入。

| 严重度 | 位置 | 问题 |
| --- | --- | --- |
| 高 | `groundtruth/collector.py:GeneralLogProvider` 与 `groundtruth/truth_verifiers/*` | 只有 SQLi 基线读写 `groundtruth/baselines.json`；非 SQLi 验证器接受 `baseline_path` 但只存内存 `_baselines`，重启即丢且无法审计 |
| 高 | `dashboard/read_views.py:EVIDENCE` / `PAYLOAD_LOCATIONS` | 证据白名单只有 5 种 SQLi 证据，非 SQLi 证据被静默过滤；载荷位置缺少 `cookie`、`xml`/`body-xml`、`file-upload` |
| 高 | `dashboard/server.py:_truth_provider` / `start_campaign` / `side_channel_defaults` | 真值提供器、路由提示、安全等级说明、基线默认参数均为按类型堆叠的硬编码分支 |
| 高 | `loop/recovery.py`、`loop/reevaluate.py` | 整体是 SQLi/DVNA 专用实现（默认 `dvna`、`RulesDetector()`、`result.label == "sqli"`、`_NORMAL_SHAPES`、`baseline_sql`） |
| 中 | `groundtruth/attack_types.py` | `baseline_kind`、`model_profile`、`payload_path`、`goal_template` 等元数据未被运行时消费，注册表与实际行为脱节 |
| 中 | `loop/automation.py:_guess_family` / `_suspicion_score` | 仅特判部分类型；`csrf`、`open_redirect` 缺专用家族推断；`command_injection`、`ssrf`、`xxe` 等共用粗糙 token 评分 |
| 中 | `loop/automation.py` / `loop/orchestrator.py` / `dashboard/read_views.py` / `dashboard/review.py` | 通用 schema 仍输出 `sqli_family`；`loop/archive.py` 仅在 SQLi 时写 `sqli_*` 报告字段 |
| 中 | `dashboard/server.py` / 前端 | `DEFAULT_LAB_ID = "sqli-labs"`、`LAB_PROFILES` 仅 SQLi 视图、远程靶场后端与前端都限制仅 SQLi；前端多处默认 `"sqli"` 与展示特判 |
| 中 | `gateway/config.py` / `gateway/detector/base.py` / `gateway/detector/profiles.py` / `gateway/proxy.py` | 缺失攻击类型时默认 `("sqli",)` / `"sqli"`，模型与网关默认值偏置 SQLi |
| 低 | `artex_adapter/capture.py` / `replay.py` | 模块说明与部分注释仍以 SQL 注入为中心；`classify_family` 用长 `if` 链并以 SQLi 兜底 |
| 低 | `labs/bwapp/profile.json` | SSRF 与 XXE 共用 `/xxe-2.php`，SSRF 引用 `xxe_baselines.json`，建议注明共享关系或统一命名 |

审查同时确认：`gateway/detector/rules/__init__.py` 的 `PACKS` 已覆盖全部 11 种攻击类型，规则包本身是并列的；`loop/evaluate.py` 的二分类指标已基于 `is_positive_label` 泛化；`GroundTruth`、`DetectionResult` 已具备 `attack_type` 字段。改造重点是外围调度、持久化、展示与默认值，不需要重写规则引擎。

## 4. 目标结构

```text
groundtruth/attack_types.py
  └─ AttackTypeSpec（唯一元数据注册表）
       ├─ detector_pack ─────────────→ gateway/detector/rules/PACKS
       ├─ truth_verifier ────────────→ truth_verifiers 工厂注册表
       ├─ baseline_kind ─────────────→ 基线存储策略（统一持久化）
       ├─ evidence_types ────────────→ 看板 / 评审 / 导出
       ├─ payload_locations ─────────→ 归一化 / 回放 / 摘要 / 前端
       └─ goal_template / payload_path
labs/<lab>/profile.json
  └─ attack_types.<type>（目标、路由、等级、基线、载荷、真值键）
dashboard/server.py
  └─ 仅做参数校验、profile 读取、工厂调用、结果返回；无按类型 if/elif
```

真值基线存储建议按如下结构组织，并按 `attack_type` 分区：

```json
{
  "schema_version": 2,
  "attack_types": {
    "sqli": {
      "sqli-labs|GET|/Less-1/|id": {"sqls": ["..."], "duration_ms": 1.2, "request_id": "r-..."}
    },
    "xss": {
      "dvwa|GET|/vulnerabilities/xss_r/|name": {"status": 200, "headers_digest": "...", "body_digest": "...", "marker": "..."}
    }
  }
}
```

各 `baseline_kind` 的具体字段由对应存储策略定义，但加载、合并、原子写入、按 `attack_type` 清理和 `sanitize` 流程一致。

## 5. 分阶段改造计划

**Phase 1：冻结契约与清理命名**

- 在 `AttackTypeSpec` 增加 `evidence_types`、`payload_locations`，并让看板/评审从注册表生成枚举；
- 统一输出 `family`，移除通用链路的 `sqli_family`；通过一次性迁移脚本处理历史数据；
- 明确 `DEFAULT_ATTACK_TYPE` 的允许使用范围，并在代码评审中禁止新增运行时默认回退；
- 补齐 `_guess_family` / `_suspicion_score` 对 `csrf`、`open_redirect` 等全部类型的支持。

> 状态（2026-12-24）：已完成。`AttackTypeSpec` 已声明 `evidence_types` / `payload_locations`，看板与评审的 `EVIDENCE` / `PAYLOAD_LOCATIONS` 改由注册表并集生成；样本与归档链路只输出 `family`，迁移脚本会把旧 `labels.sqli_family` 合并到 `family` 并移除旧键；家族推断与可疑度评分已覆盖全部 11 种攻击类型，全量测试通过。

**Phase 2：统一真值与基线持久化**

- 抽出统一基线存储层，按 `attack_type` 分区持久化；将非 SQLi 验证器的 `_baselines` 迁移到该存储；
- 建立 `truth_verifier` 工厂注册表，替换 `_truth_provider` 的 `if/elif` 链；
- 泛化 `loop/reevaluate.py` 的基线恢复逻辑，按攻击类型处理，不再只认 `baseline_sql`；
- 为全部 11 种类型补“采集 → 持久化 → 重载 → 判真”测试。

> 状态（2026-12-24）：已完成。`groundtruth/baseline_store.py` 提供 `schema_version=2`、按 `attack_type` 分区的原子基线存储与 `TextBaselineMixin`，SQLi 与全部非 SQLi 验证器共享持久化基线；`groundtruth/truth_verifiers/factory.py` 按 `truth_verifier` 注册并构造提供器，`dashboard/server.py:_truth_provider` 仅转发参数；`loop/reevaluate.py` 按 campaign 的攻击类型构造提供器并从 `baseline_sql` / `baseline_text` 恢复基线；11 种类型的基线闭环测试已补齐。

**Phase 3：配置数据化**

- 把 route hints、goal 模板、安全等级说明、基线默认值、允许类型全部下沉到 `labs/<lab>/profile.json`；
- 删除 `dashboard/server.py` 中的 `side_channel_defaults` 和按类型/靶场分支；
- 远程靶场能力声明统一由后端返回、前端读取；
- 前端默认值与展示名称由 API 元数据驱动。

> 状态（2026-12-24）：已完成。10 个靶场清单的每个 `attack_types.<type>` 都声明了 `baseline_default`（参数、方法、良性值与额外字段）及 `route_hint` / `success_criterion`；DVWA/bWAPP 清单声明 `allowed_security_levels`、`level_instructions`、`default_security_level` 与 `level_notes`，DVWA SQLi High 的基线路径偏好也由清单控制。`dashboard/server.py` 的 `side_channel_defaults`、路由提示/等级说明字典与按类型/靶场分支已删除，`start_campaign` 改为消费 profile 并通过 `_compose_goal` / `_default_baseline_spec` 组装目标与基线；远程靶场支持矩阵由 `remote_labs.capabilities()` 统一声明并通过 `/api/remote-labs` 与 `/api/state` 返回；前端攻击类型、安全等级、靶场与攻击类型展示名改为读取 API 元数据，移除了 `"sqli"` 回退与 `label === "sqli"` 特判；`tests/test_profile_config.py` 覆盖配置完整性、目标/基线组装、远程能力与前端元数据约束，全量测试通过。

**Phase 4：工具泛化与收尾**

- 泛化或隔离 `loop/recovery.py`、`loop/cli.py` 中的 SQLi 专用默认值与逻辑；
- 清理网关、模型 profile、`DetectionResult` 中的 SQLi 隐式默认；
- 为 `labs/bwapp` 的 SSRF/XXE 共享基线补充配置说明；
- 跑通全部 11 种攻击类型的并列性测试矩阵。

> 状态（2026-12-24）：已完成。`loop/recovery.py`、`loop/cli.py`、`request_baseline.py`、`text_baseline.py` 的 SQLi 专用逻辑已显式隔离并标注，`capture` 等通用入口要求显式传入 `--attack-type`；`GatewayConfig`、规则检测器、模型 profile、`DetectionResult`、`GroundTruth` 与真值工厂移除了 SQLi 缺省，缺失/未知类型在运行时显式报错，良性结果统一为中性 `unknown`；`labs/bwapp/profile.json` 补充 SSRF/XXE 共享基线说明与配置约束；`tests/test_attack_parity.py` 新增覆盖全部 11 种类型的基线/真值/看板评审/归档导出/重评估/配置解析/前端元数据测试矩阵及缺失、未知类型反向用例，全量测试 480 项通过。

## 6. 验收标准

满足以下条件后，视为攻击类型并列化完成：

1. 代码检索 `DEFAULT_ATTACK_TYPE`、`"sqli"` 默认值不再出现在运行时公共调度、归档、看板、网关缺省和前端回退中（CLI 演示默认值与迁移脚本除外）。
2. 任意攻击类型的基线可以落盘并在进程重启后复用；看板与评审可看到该类型的全部证据与载荷位置。
3. `dashboard/server.py` 中不存在按 `attack_type` / `lab_id` 堆叠的启动配置分支；新增一种攻击类型只需新增注册表条目、规则包、验证器、profile 配置与测试。
4. 归档、导出、重评估、指标计算在 11 种类型上行为一致，无 SQLi 专用条件字段或兼容兜底。
5. 测试矩阵对 11 种类型全部通过，且包含“缺失/未知攻击类型必须显式失败”的反向用例。
