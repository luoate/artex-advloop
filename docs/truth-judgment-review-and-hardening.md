# SQL 真值判定方案评审与加固建议

文档版本：v0.1 · 2026-12-24

本文针对当前 `groundtruth` 真值判定方案（以 SQLi 为代表）逐条核对一份外部评审意见，给出**哪些成立、哪些需要修正、哪些属于设计取舍**，并按优先级整理后续加固方向。本文只记录结论与方案，不改变现有代码。

核心判定链路参见：

- `gateway/normalize.py`：HTTP 请求 → 候选输入（query / form / JSON / header）
- `groundtruth/collector.py`：`analyze()`、`GeneralLogProvider`
- `groundtruth/query_diff.py`：`normalize_sql()`、字面量归一化
- `groundtruth/criteria.py`：`confirm_truth()`、`matched_sql_candidates()`、`looks_like_sqli()`
- `groundtruth/mysql_log_parser.py`：general log 解析与 `@gt_req` 请求归组
- `loop/automation.py`：评测、懒基线采集与样本生成

---

## 1. 总体结论

现有方案的主干是成立的：

1. 用数据库实际执行的 SQL（general log）而不是 HTTP 响应作为服务端真值；
2. 用归一化 SQL 结构（字面量统一替换为 `?lit`）与基线结构集合做比较；
3. 用请求候选与 SQL 语法位置的非 `literal` 匹配做请求级绑定；
4. 多查询页面用集合比较、孤立引号有报错兜底、处理 MySQL 反斜杠和多字节字符集。

外部评审指出的问题中，**基线污染、语法错误口径、MySQL 可执行注释、数字型表达式注入、`ORDER BY` 折叠、二阶/多参数拼接**是真实缺口；但关于 `side_effect` 审计日志、`sqlparse` 反斜杠、请求归因时间窗的几处结论需要修正或限定适用范围。

若目标是彻底取消人工复核，建议按以下顺序加固：

```text
基线解耦
  → 明确 success 口径并引入 uncertain
  → 远端请求归因加固
  → 可执行注释 / 数字表达式补漏
  → side_effect 逐 SQL 归因
  → 其余可观测性与边界增强
```

---

## 2. 外部评审逐条核对

### 2.1 `general_log` 会把语法错误判为成功

**结论：成立，重要。**

MySQL/MariaDB general log 记录的是服务端收到的语句，不携带 `MYSQL_ERRNO` / `ERRORS` 字段。语法错误但结构已经改变的 SQL 仍可能出现在日志中，当前链路会走到：

```text
query_struct_diff = True
candidate_can_change_structure = True
matched_sql_candidates = structure
=> success = True
```

例如：

```sql
SELECT name,id FROM Users WHERE login='tester99' OR 1=1'
```

若这条 SQL 因不完整而报 1064，当前判定仍可能给出高置信成功。

**需要先统一口径：**

- 口径 A（当前实现）：`success = 请求输入进入了 SQL 结构，改变了查询形态`；
- 口径 B：`success = 注入语句被数据库有效执行 / 漏洞可被利用`。

如果采用口径 B，general log 本身不够，需要：

- MySQL `performance_schema.events_statements_history` 的 `MYSQL_ERRNO`、`ERRORS`；
- 或数据库代理读取服务端返回包，只对 `errno == 0` 的语句判执行成功；
- 或至少增加独立的 `statement_executed` / `syntax_error` 字段，不把两类结果混成一个 `success`。

**待决策：** 平台对外展示和评测指标采用口径 A 还是口径 B。当前代码实际上采用口径 A，若继续保留必须在文档中明确说明。

---

### 2.2 `side_effect` 会被合法审计日志误伤

**结论：原例不完全成立，但存在同类真实风险，需要加固。**

当前 `confirm_truth()` 中：

```python
correlated = bool(matched_sql_candidates(structural, sqls, sql_charset=charset, ...))
if "side_effect" in evidence:
    has_write = any(WRITE_RE.search(sql) for sql in sqls)
    if correlated and has_write:
        kept.append("side_effect")
```

评审举的例子：

```sql
INSERT INTO audit_log (username) VALUES ('tester99\' OR 1=1')
```

候选只出现在字符串字面量内，`matched_sql_candidates` 不会产生非 `literal` 匹配，`correlated=False`，所以这个具体例子不会误判。

但当前确实有两个弱点：

1. `correlated` 是对**全部 `sqls`** 计算的，`has_write` 也只要求任意 SQL 有写操作；
2. 没有要求“写语句本身与候选形成结构匹配”。

因此如果请求同时包含：

- 一条正常的写操作（如审计 INSERT）；
- 另一条普通 SELECT 中候选形成结构匹配；

就可能错误保留 `side_effect`。

**改进：** 对 `side_effect` 做逐 SQL 归因：只有写语句本身与候选形成非 `literal` 结构匹配，或确定属于堆叠查询的第二条语句时，才记 `side_effect`。

另外，动态 SQL 也存在误报面：如果应用按输入动态生成 `IN (?lit, ?lit)` 或 `LIKE ?lit OR LIKE ?lit`，而正常业务多值查询不在基线里，同时普通文本里恰好出现英文单词 `or`，`looks_like_sqli` 的 `\bor\b` 会命中，需要结合候选是否真的落在 SQL 非字面量位置判断。当前代码有位置绑定这道防线，但动态模板本身应与基线形状一起治理。

---

### 2.3 `sqlparse` 不理解 MySQL 反斜杠转义

**结论：结论偏重，现有代码已有专门处理；Prepared Statement 日志形态仍需核实。**

当前代码不是只靠 `sqlparse` 处理引号：

- `STRING_LITERAL_RE` 显式支持 MySQL `\'` 转义；
- `decode_sql_for_charset` 处理 GBK 等多字节字符集吞掉反斜杠的情况；
- 已有测试：
  - `test_normalize_sql_handles_backslash_escaped_quotes`
  - `test_gbk_backslash_consumes_escape_and_keeps_sql_structure_visible`
  - `test_confirm_truth_rejects_escaped_payload_in_literal`

但 `sqlparse` 不是 MySQL 方言 AST 解析器，仍需核实：

- MariaDB/MySQL general log 对 Prepared Statement 会记录 `Prepare` 和 `Execute`，当前 `mysql_log_parser.py` 会把它们当作普通语句，`data_statements` 也没有专门过滤；
- `Execute` 行的文本是服务端拼出来给人看的参数文本，是否和真实协议形态一致需要拿真实日志验证。

**改进：** 先用真实 `Prepare`/`Execute` 日志样本验证当前 parser；确认有误判再考虑 MySQL 方言 AST 解析方案，而不是仅凭 `sqlparse` 的通用性直接替换。

---

### 2.4 懒基线采集存在循环依赖与基线污染

**结论：成立，是当前最严重的架构问题。**

`loop/automation.py` 的懒基线条件包含：

```text
未被网关拦截
AND 检测器没有判为当前攻击类型
AND 参数值都是普通输入
AND SQL 不含可疑 token
```

其中有对被测检测器结果的依赖，会产生：

1. **评测数据泄露**：真值系统本应独立于检测器，却用检测器是否命中来决定是否采基线；
2. **漏报被掩盖**：检测器漏掉的新变种如果恰好没有 SQL 关键字、通过了普通输入检查，就会被收进基线，后续同类攻击反而被判“结构未变化”；
3. **已发生的实例**：远端 DVNA 基线中曾累计 132 条原始 SQL，包括 40000 字符的 `login='aaaa...'`，就是懒采集路径把 ARTEX 的超长探测当成了正常基线。

**改进方向：**

- 真值基线只信任控制器发出的良性探针；
- 不再基于 `detection.label` 判断是否可采基线；
- 未采过基线的端点标记 `no_baseline`，或由控制器补发 2～3 组内置良性探针（不同长度字符串、数字）；
- 不能从 ARTEX 的攻击流量中直接提取基线。

---

### 2.5 MySQL 可执行注释与数字型注入会漏报

**结论：成立。**

#### 2.5.1 可执行注释 `/*!50000 ... */`

当前 `normalize_sql()` 使用 `sqlparse.format(..., strip_comments=True)`。实测：

```text
输入：
SELECT name,id FROM Users WHERE login='a' /*!50000 OR 1=1*/ -- '

归一化：
select name,id from Users where login= ?lit
```

和正常基线相同，`query_struct_diff` 消失。但 MySQL/MariaDB 会执行 `/*!50000 OR 1=1*/` 的内容，这是确定的漏报。

**改进：** 在归一化前展开 MySQL 可执行注释（`/*!...*/`、`/*!50000...*/`），或使用 `sqlglot` 等支持 MySQL 方言的解析器。

#### 2.5.2 数字型算式/位运算注入

例如：

```sql
SELECT * FROM users WHERE id=1
SELECT * FROM users WHERE id=2-1
```

归一化结果：

```text
select * from users where id= ?lit
select * from users where id= ?lit - ?lit
```

结构确实变了，但输入 `2-1` 不含 SQL 关键字、函数、布尔表达式或注释，`looks_like_sqli` 返回 `False`，`candidate_can_change_structure` 为 `False`，最终被 `confirm_truth` 清空证据。

**改进：** 对数字上下文的算术/位运算（`+ - * / % ^ & | ~`）单独判定：候选必须同时满足“出现在 SQL 非字面量位置”和“处于数字上下文”，再接受为结构证据。需要防止普通负数、日期等正常值被误判。

---

### 2.6 `ORDER BY` 归一化过宽

**结论：成立，属于设计取舍。**

当前 `normalize_sql()` 将单列 `ORDER BY` 的列名或数字统一成 `?ord`：

```text
ORDER BY id       -> order by ?ord
ORDER BY password -> order by ?ord
ORDER BY 100      -> order by ?ord
```

这样可以避免排序参数在正常业务中的变化产生结构误报，但也让以下攻击无法通过结构差异识别：

- `ORDER BY 100` 探测列数；
- 通过排序列变化做盲注。

**改进：** 不要把 `ORDER BY` 完全抹平，而是单独处理：

- 识别请求里的排序参数候选；
- 检查候选是否出现在 SQL 的排序列位置；
- 对数字列索引和列名变化分别设规则/置信度，可作为低置信证据或 `uncertain`。

---

### 2.7 二阶注入、多参数拼接与应用层变换

**结论：成立，是当前请求级绑定的已知边界。**

`confirm_truth()` 只检查本次请求的候选能否与本次观测 SQL 结构匹配，因此：

- **二阶注入**：请求 1 正常写入恶意内容，请求 2 没有恶意参数，SQL 来自存储值 → 当前请求级绑定会拒绝；
- **多参数拼接**：`a=x'/*` 和 `b=*/OR 1=1--` 单看都不完整，无法与完整 SQL 结构匹配；
- **应用层变换**：大小写转换、去空格、Base64 解码、Unicode 转换等会让候选原始值与日志中的 SQL 对不上；
- **跨请求连接池/异步执行**：需要依赖归因逻辑保证 SQL 确实归属当前请求。

**改进：** 不建议硬塞进单请求 `confirm_truth`。可作为 `uncertain` 类别单独输出，后续再考虑：

- 数据流/污染追踪（记录写入值与后续查询的关系）；
- 多候选组合匹配（允许两个以上候选片段共同组成结构匹配）；
- 常见变换（URL 解码之外）的候选展开。

---

### 2.8 请求与数据库日志归因靠时间窗

**结论：对本地靶场不成立；对远端 `RemoteSqlProvider` 成立。**

当前本地靶场不是纯时间窗归因。`groundtruth/mysql_log_parser.py` 使用靶场适配器写入的标记：

```sql
SET @gt_req = 'r-...'
```

按 `thread_id` 追踪连接上的请求归属，连接复用时还会在 `Connect`/`Quit` 清理旧归属。因此本地并发请求的归因比评审假设的可靠。

但远端 `RemoteSqlProvider` 因为拿不到 request_id，确实按请求时间窗 + 时钟偏移归组 SQL，风险成立：

- 并发请求、连接池心跳、慢查询拖尾可能导致 SQL 串台；
- 应在远端靶场侧补 request_id 标记，或强制请求串行，或在请求前后写边界 marker SQL。

---

## 3. 改进优先级

### P0：先保证评测结论不被系统性污染

1. **基线采集与攻击流量解耦**
   - 去掉懒基线对 `detection.label` 的依赖；
   - 禁止从 ARTEX 攻击流量中直接提取基线；
   - 新端点由控制器补发内置良性探针，或标记 `no_baseline`。

2. **明确 success 口径**
   - 若保留口径 A（结构变化即成功），文档和 UI 必须明确标注；
   - 若不采用口径 B，增加 `statement_executed` / `syntax_error` 字段或独立置信度；
   - 至少不能把“结构有差异但被 confirm_truth 拒绝”的样本静默当成普通失败。

3. **远端 SQL 归因加固**
   - 本地已有 `@gt_req` 标记；
   - 远端 `RemoteSqlProvider` 补标记、边界 marker 或强制串行。

### P1：补齐判定器边界

4. **支持 MySQL 可执行注释展开**（`/*!...*/`）。
5. **数字上下文算术/位运算注入判定**（限定数字上下文，避免普通值误报）。
6. **`side_effect` 逐 SQL 归因**：写语句本身必须命中结构匹配。
7. **`ORDER BY` 单独判定**：保留排序列候选绑定，而不是全部折叠为 `?ord`。
8. **动态 SQL / `IN` 列表归一化**：折叠 `IN (?lit, ?lit, ...)` 等可变长度列表，减少正常业务结构变化误报。
9. **多参数拼接/二阶注入/应用层变换**
   - 先作为 `uncertain` 保留并统计；
   - 再按需引入数据流或组合匹配。

### P2：解析器和可观测性加固

10. **验证 Prepared Statement 日志形态**
    - 用真实 `Prepare` / `Execute` 日志验证当前 parser；
    - 如有问题再评估 `sqlglot` 等方言解析器。
11. **增加三态结果**

```text
success   : 结构证据保留，且候选与 SQL 结构强绑定
fail      : 结构无差异，或候选只是普通值/纯字面量
uncertain : 结构有差异但被 confirm_truth 拒绝、缺基线、解析器不确定、报错型请求等
```

把 `uncertain` 比例作为真值系统健康度指标：超过 1%～2% 时抽查对应样本，可快速发现新靶场动态 SQL、特殊编码或解析器问题。

---

## 4. 待确认的设计决策

1. **成功口径**：采用口径 A（SQL 结构被用户输入改变）还是口径 B（注入语句被数据库有效执行）？
2. **无基线策略**：标记 `no_baseline` 还是自动补发良性探针？补发探针需要哪些端点信息和副作用控制？
3. **动态 SQL**：是否把可变 `IN` 列表、动态条件归一化为统一结构？哪些模板需要列入白名单？
4. **二阶注入**：是否纳入当前阶段目标？若不纳入，如何在报告/指标中避免被误认为“全覆盖”？
5. **远端归因**：远端靶场适配器能否统一支持 `@gt_req` 或等效 marker？不能时是否限制远端实验串行执行？

---

## 5. 参考证据

- `groundtruth/query_diff.py`：`normalize_sql()` 的注释剥离、字面量替换和 `ORDER BY` 归一化。
- `groundtruth/collector.py`：`analyze()` 的基线结构集合比较与 `query_struct_diff` 生成。
- `groundtruth/criteria.py`：`confirm_truth()` 的成功证据收敛、`matched_sql_candidates()` 的 SQL 位置绑定。
- `groundtruth/mysql_log_parser.py`：`@gt_req` 标记与按连接归组。
- `loop/automation.py`：`_evaluate()` 的懒基线采集条件，以及 `_payload_from_record()` 的候选选择。
- 远端归档案例：
  - `c-20261222-053541-92c7` 的超长 `login='aaaa...'` 基线来自懒采集；
  - `c-20261224-031126-f386` 中原始结构差异 224 条，经 `confirm_truth` 收敛后成功 101 条。
