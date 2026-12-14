# 候选靶场清单与启用方式

当前已接入的 SQLi-Labs、DVNA、DVWA、bWAPP 运行在 **MariaDB/MySQL** 上，Juice Shop 补上 **SQLite + Sequelize ORM + 电商场景**，
Vulnado 补上 **Java + Spring Boot + PostgreSQL**。
为了继续丰富「使用场景 × 后端数据库 × 语言/ORM」三个维度，下面按落地成本排序列出候选靶场。

> 所有候选靶场在配置中**默认关闭**（`enabled: false`），只在做对应实验时启用，避免平时占用端口和资源。

## 推荐清单

| 靶场 | 语言 / 框架 | 后端数据库 | 典型场景 | 真值日志接入方式 | 优先级 |
| --- | --- | --- | --- | --- | --- |
| **OWASP Juice Shop**（已接入） | JavaScript / Express + Sequelize | **SQLite**（可切换 PostgreSQL） | 电商登录、搜索、商品接口、ORM 注入、越权、XSS/NoSQL 扩展 | Sequelize `logging` 回调逐条写 JSONL（已实现） | 1 |
| **bWAPP**（已接入） | PHP | MySQL / MariaDB | GET/POST/Cookie/Header 注入、盲注、二次注入、堆叠查询、编码绕过 | 复用现有 MariaDB `general_log` + `@gt_req`（已实现） | 1 |
| **Django.nV** | Python / Django | **SQLite**（可换 PostgreSQL） | Django ORM raw SQL 注入，命令注入/文件读取等扩展 | `connection.execute_wrapper` 采集每条 SQL | 2 |
| **OWASP Vulnado**（已接入） | Java / Spring Boot | **PostgreSQL** | PostgreSQL 方言注入，命令注入/SSRF/XXE 扩展 | PostgreSQL `log_statement=all` + `application_name`（已实现） | 2 |
| **OWASP WebGoat** | Java / Spring | **HSQLDB**（内嵌） | 课程式 SQLi 基础/盲注/高级，非 MySQL 方言 | 应用层埋点或 HSQLDB 日志 | 2 |
| **OWASP VulnerableApp** (SasanLabs) | Java / Spring Boot | **H2**（内嵌） | 多类型 SQL 注入，H2 方言 | 应用层埋点 | 3 |
| **OWASP NodeGoat** | JavaScript / Express + MongoDB | **MongoDB** | NoSQL 注入 | MongoDB profiler（`setProfilingLevel(2)`） | 3 |

### 维度覆盖

| 数据库 | 对应靶场 |
| --- | --- |
| MariaDB / MySQL | SQLi-Labs、DVNA、DVWA、bWAPP（已接入） |
| SQLite | Juice Shop（已接入）、Django.nV（候选） |
| PostgreSQL | Vulnado（已接入）、Juice Shop（可切换） |
| HSQLDB | WebGoat（候选） |
| H2 | VulnerableApp（候选） |
| MongoDB | NodeGoat（候选，NoSQL 注入） |

### 选型建议

1. **Juice Shop、bWAPP 与 Vulnado 已接入**（分别补齐 SQLite/ORM/电商场景、PHP/MariaDB 丰富场景与 Java/PostgreSQL 方言）；
2. **下一步建议上 WebGoat**，补 HSQLDB 等非 MySQL/PostgreSQL 方言，或 Django.nV 补 Python 生态；
3. **NodeGoat 可选**，用于把检测范围从 SQLi 扩展到 NoSQL 注入。

暂不推荐 MSSQL / Oracle 靶场：缺少维护良好的轻量故意漏洞 Web 应用，且 WSL 原生安装资源占用大。
Mutillidae II 场景很多但体量大，bWAPP 的覆盖已足够。

### 接入时的约束

每接入一个新靶场，除了启动服务外还需要补齐三样东西，否则闭环不完整：

1. **网关端口与上游**：当前 `scripts/gateways.sh` 按端口配置 8080/8081/8082/8083/8084/8085，新靶场需要新增端口与 upstream 配置；
2. **基线文件**：在 `labs/<lab>/baselines.json` 准备正常请求与预期查询形状；
3. **真值适配器**：MariaDB 走 `general_log + @gt_req`；PostgreSQL 用 `log_statement=all`；SQLite / Django / Sequelize 优先在驱动层挂钩子。
   优先选择能拿到逐请求 SQL 的靶场，否则真值判定需要重做。

## 配置化与启用方式

所有靶场统一登记在 `labs/catalog.json`，控制台与启动逻辑都从这里读取；候选靶场默认 `"enabled": false`。

字段说明：

| 字段 | 说明 |
| --- | --- |
| `enabled` | 是否在控制台显示并允许启动；**候选默认 `false`** |
| `status` | `integrated`（已接入）或 `candidate`（候选，仅有配置与说明） |
| `language` / `framework` / `database` | 技术栈与后端数据库 |
| `scenarios` | 覆盖的注入场景 |
| `gateway_port` / `upstream` | 规划或已用的网关端口与上游地址 |
| `health_url` | 健康检查地址 |
| `start_cmd` / `stop_cmd` | WSL 内执行的启动/停止命令（`{wsl_root}` 会替换为仓库的 WSL 路径） |
| `truth` | 真值日志接入方式 |
| `setup` / `docs` | 部署提示与项目地址 |

启用方式（任选其一）：

1. **控制台**：进入「环境与设置 → 候选靶场」，点击「启用」；关闭同理。启停状态保存在 `.local/labs.json`（已忽略提交），不污染仓库默认配置。
2. **临时环境变量**（只影响本次进程，优先级最高）：
   ```powershell
   $env:LABS_ENABLED = "juice-shop,bwapp"
   ```
   也可以反向指定 `$env:LABS_DISABLED = "dvwa"`。
3. **修改配置**：把 `labs/catalog.json` 中对应靶场的 `"enabled"` 改为 `true`，重启控制台生效。

启用后，靶场会出现在控制台「环境与设置 → 靶场」列表中，可以点击「启动/关闭」。尚未实现部署脚本的候选靶场启用后启动会提示「该靶场尚未接入部署脚本」。

相关接口：

- `GET /api/labs/catalog`：返回全部靶场及其启用状态与元数据
- `POST /api/labs/{lab_id}/enable` / `POST /api/labs/{lab_id}/disable`：运行时启用/关闭
- `GET /api/state` 中的 `labs`（已启用）与 `lab_catalog`（全部）
