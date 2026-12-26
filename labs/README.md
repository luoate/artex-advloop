# 靶场

十一个已接入靶场全部通过 Docker Compose 运行。每个靶场使用单独的 Compose 项目、内部网络和数据卷，并由本机 Nginx 入口发布 HTTP 服务；数据库端口不暴露到宿主机。

| 靶场 | 地址 | 运行方式 | 网关端口 |
| --- | --- | --- | --- |
| SQLi-Labs | http://127.0.0.1:18080 | PHP + 独立 MariaDB 容器 | 8080 |
| DVNA | http://127.0.0.1:18082 | Node 18 + 独立 MariaDB 容器 | 8081 |
| DVWA | http://127.0.0.1:18081 | PHP + 独立 MariaDB 容器 | 8082 |
| Juice Shop | http://127.0.0.1:18083 | 官方 Node 18 release + SQLite 命名卷 | 8083 |
| bWAPP | http://127.0.0.1:18084 | PHP + 独立 MariaDB 容器 | 8084 |
| Vulnado | http://127.0.0.1:18085 | Java + 独立 PostgreSQL 容器 | 8085 |
| NodeGoat | http://127.0.0.1:18089 | Node 18 + 独立 MongoDB 4.4 容器 | 8087 |
| Flask SSTI | http://127.0.0.1:18090 | Python Flask + Jinja2 | 8088 |
| WebGoat | http://127.0.0.1:18091 | Java 11 + Spring Boot + 内嵌 HSQLDB | 8089 |
| Django.nV | http://127.0.0.1:18092 | Python 3.12 + Django 5 + SQLite | 8091 |
| VulnerableApp | http://127.0.0.1:18088 | Java 17 + Spring Boot + 内嵌 H2 | 8093 |

应用代码位于仓库 `labs/<lab>/app/`；
SQLi-Labs、DVNA、DVWA、bWAPP、Vulnado、NodeGoat、Flask SSTI、WebGoat、Django.nV 从源码构建，Juice Shop 使用官方发布包并叠加真值采集代码，VulnerableApp 使用官方镜像并按本地靶场镜像命名约定包装。
`scripts/labs-docker.sh` 是十一个靶场统一的生命周期入口。Vulnado 保留自己的 Compose 文件、Dockerfile 和 PostgreSQL 服务，以维持单靶场隔离。迁移备份在忽略提交的 `.local/migrations/`。

## 配置化与候选靶场

所有靶场（含尚未接入的候选靶场）统一登记在 [`labs/catalog.json`](catalog.json)，
记录包含技术栈、数据库、场景、网关端口与真值接入方式。所有靶场服务默认关闭。
每个已接入靶场的 `profile.json` 还在各攻击类型下声明 `flag_targets`（`db` / `file` / `template`），
实验启动时按所选攻击类型取并集注入对应的 Flag 落点；`xss`、`csrf`、`open_redirect` 等没有服务端可读落点的类型为空数组。
创建实验时选择已接入靶场，系统会自动启动；一轮 campaign 结束或被停止后会自动关闭。
控制台「环境与设置」对每个已接入靶场提供一个启动/关闭开关和一个重置按钮：

- 启动/关闭只控制靶场服务，不清理数据库或应用数据；
- 重置会清空该靶场的数据、重新写入初始种子，并在完成后启动靶场；
- 重置前控制台会要求确认，实验运行期间不允许重置。

候选靶场只作为待接入清单展示，不能从控制台启动或重置。旧的启用配置和 API 仅为兼容保留，不再作为靶场运行状态的控制方式。

候选靶场推荐清单、数据库多样性与接入步骤见
[`docs/lab-candidates.md`](../docs/lab-candidates.md)。

每个靶场一个网关端口：ARTEX 通过 IP 访问靶场，Host 头无法用来选上游，
所以用端口区分，避免串流。

## 入口覆盖范围

`LAB_PROFILES` 的默认目标、`labs/<lab>/baselines.json` 与 `payloads.jsonl` 均按靶场实际可注入入口维护，不再只覆盖单个页面：

- **SQLi-Labs**：覆盖全部 69 个 `Less-*` 课程目录（Less-1..65 与 Less-25a/26a/27a/28a）。GET `id` 课程（Less-1..10、23、25、25a、26、26a、27、27a、28、28a、29..33、35、36、38..41）、GET `id` 挑战课（Less-54..65，先访问页面获取 `challenge` Cookie）、POST `uname/passwd/submit` 课程（Less-11..22、34、37；Less-18/19 使用 `User-Agent`/`Referer` 头部注入，Less-20..22 使用 `uname` Cookie 注入）、ORDER BY 课程（Less-46..53 的 `sort` 参数）以及登录表单课程（Less-24/login.php、Less-42..45/login.php 的 `login_password` 字段）都有对应基线与载荷。Less-24 二级注入使用多步链路：先通过 `pre` 依次注册带载荷用户名并登录，再在 `/Less-24/pass_change.php` 改密触发 UPDATE；基线/载荷用户名由 5 位随机 nonce 加载荷组成以适配 `username varchar(20)`。`ReplayHarness` 的准备请求被网关拦截时不再发送后续请求，直接按网关拦截记录样本。
- **DVWA**：low/medium/high 三档都同时覆盖 `SQL Injection`（`/vulnerabilities/sqli/`）与 `SQL Injection (Blind)`（`/vulnerabilities/sqli_blind/`）；high 档 Blind 页面通过 Cookie `id` 注入，基线使用 `send_param: false` 与 `cookies.id`。
- **bWAPP**：覆盖 `sqli_1.php` 至 `sqli_17.php` 的 GET/POST/头部/XML 入口（`sqli_8-2.php` 为 `text/xml` 请求体、`sqli_10-2.php` 为 JSON 接口、`sqli_17.php` 为 User-Agent 存储型注入、`sqli_5.php` 为 SOAP 调用），`sqli_2-ps.php` 与 `sqli_13-ps.php` 作为预编译安全对照页保留基线。
- **Juice Shop**：覆盖 `GET /rest/products/search?q=` 与 `POST /rest/user/login`（JSON `email`/`password`）两个原生 SQL 拼接入口。
- **DVNA / Vulnado**：源码中只有 `POST /app/usersearch`（DVNA，其余路由走 Sequelize ORM）与 `POST /login`（Vulnado，其余路由使用 PreparedStatement）存在原生 SQL 拼接，因此保持单入口覆盖。

## 启动 / 重配

所有靶场默认关闭。统一命令结构如下：

```bash
bash scripts/labs-docker.sh sqli-labs build
bash scripts/labs-docker.sh sqli-labs start
bash scripts/labs-docker.sh sqli-labs status
bash scripts/labs-docker.sh sqli-labs logs
bash scripts/labs-docker.sh sqli-labs stop
bash scripts/labs-docker.sh sqli-labs reset
```

十一个靶场都使用相同命令结构。启动会等待应用和入口健康检查。普通关闭保留命名卷，重置会删除指定靶场的数据卷后重新初始化并启动。首次运行会导入迁移前保存的 SQL/SQLite 快照。

## 真值机制

1. 网关给每个请求生成 `request_id`，以 `X-GT-Request-ID` 转发。
2. `gt-prepend.php` 通过 auto_prepend 对所有请求生效：
   - 用 mysqli 重新实现 PHP 8 已移除的 `mysql_*` API，使原版源码无需改动；
   - 在数据库连接上执行 `SET @gt_req='<request_id>'`。
3. MariaDB general log 按 `@gt_req` 把每条 SQL 归属到请求。
4. `groundtruth` 对比该请求的查询结构与基线，产出 `success` / `evidence`。

已验证的三条路径：

| payload | 真值证据 |
| --- | --- |
| `1`（正常） | 无，success=false |
| `1' OR 1=1-- ` | `query_struct_diff` |
| `1' AND SLEEP(3)-- ` | `query_struct_diff` + `time_based`（响应 3000ms） |
| `0' UNION SELECT 1,2,3-- ` | `query_struct_diff` |

## DVNA（Node + MySQL）

```bash
bash scripts/labs-docker.sh dvna start
```

- 源码在 `labs/dvna/app/`，镜像构建时在容器内安装生产依赖；MariaDB 与应用镜像分开运行。
- `labs/dvna/gt-prepend.js` 用 `node -r` 预加载：从 `X-GT-Request-ID` 取请求 id，
  包住每个 express 路由层建立上下文，再包住 mysql2 的 `Connection.query`，
  在每条 SQL 前执行 `SET @gt_req`。
- `labs/dvna/gt-shims.js` 提供 bcryptjs 与 libxmljs 垫片（原生模块无法编译）。
- 首次运行会种一个 `admin@example.com / admin123` 账号，并把登录 cookie 写入
  `labs/dvna/session.json`，供基线/回放使用。

注入点：`POST /app/usersearch`，字段 `login`，拼进
`SELECT name,id FROM Users WHERE login='<input>'`。

## DVWA（PHP + MySQL，难度阶梯）

```bash
bash scripts/labs-docker.sh dvwa start
```

- 源码在 `labs/dvwa/app/`（`digininja/DVWA`，官方镜像已不可用）。
- 容器首次启动时建库，之后保留已有 DVWA 数据；登录 `admin/password` 后把同一登录会话和不同的 security cookie 写到
  `labs/dvwa/session-low.json`、`session-medium.json`、`session-high.json`。
  PHPSESSID 会过期；过期后重新启动靶场刷新会话，再跑自动化 campaign。
- 真值埋点改在 `dvwaDatabaseConnect()` 一处，连上后执行 `SET @gt_req`。
- 注入点包括 `SQL Injection`（`/vulnerabilities/sqli/`）与 `SQL Injection (Blind)`（`/vulnerabilities/sqli_blind/`）：
  low 档均为 GET `id`；medium 档均为 POST 表单 `id`（数值型）；high 档 SQL Injection 通过
  `POST /vulnerabilities/sqli/session-input.php` 写入 session 后访问页面触发，Blind 页面通过 Cookie `id` 注入。
  控制台里在 DVWA 下拉中选择难度。
- High 档通过 `POST /vulnerabilities/sqli/session-input.php` 把输入写进 PHP session，随后访问
  `GET /vulnerabilities/sqli/` 执行查询。靶场埋点会把后续 SQL 归属到前一条 session-input 请求，
  基线和固定样本回放也会按这两个请求的顺序运行。
- 注入 SQL 与另一条 `SELECT COUNT(*)` 同页出现，所以基线按"整页查询集合"比对，
  不会把 COUNT 误当注入。

## Juice Shop（Node + SQLite，ORM/原生查询）

```bash
bash scripts/labs-docker.sh juice-shop start
```

- 应用本体在仓库 `labs/juice-shop/app/`（官方 v17.3.0 Linux release 包内容，已编译的 `build/`、
  前端产物、TS 源码与种子数据；不含 `node_modules`）。
- 构建时校验固定 SHA-256 的官方 v17.3.0 Node 18 release 包，再叠加仓库里的真值埋点源码；SQLite 文件保存在专属命名卷。
- release 的原生模块（`libxmljs`、`sqlite3`）按官方 Node 18 ABI 编译；容器使用固定的 Node 18.20.4 基础镜像运行。
- `labs/juice-shop/gt-prepend.js` 用 `node -r` 预加载：
  - 从 `X-GT-Request-ID` 取请求 id，用 `AsyncLocalStorage` 贯穿 express 路由；
  - 包装 Sequelize 构造函数注入 `logging` 回调，把每条 SQL 以 JSONL 追加到
    `labs/juice-shop/gt/queries.jsonl`（字段 `request_id` / `sql` / `timestamp`），
    由 `groundtruth.collector.JsonlQueryLogProvider` 读取；
  - 跳过 SQLite 事务/schema 管道语句，以及 Juice Shop 全局挑战检查中间件产生的噪声查询，
    保证正常请求与注入请求的查询集合只反映接口本身。
- 注入点一：`GET /rest/products/search?q=`，`q` 直接拼进
  `SELECT * FROM Products WHERE ((name LIKE '%<q>%' ...))`（SQLite 语法，注释用 `-- `，
  注意原文有两层括号，curated payload 里用 `'))-- ` 闭合）。
- 注入点二：`POST /rest/user/login`（JSON 字段 `email`/`password`），`email` 直接拼进
  `SELECT * FROM Users WHERE email='<email>' AND password='<hash>'`。
- 基线 `q=apple` 与登录 JSON 各一条；`labs/juice-shop/payloads.jsonl` 预置两个入口的 boolean / union / error / stacked / time 样本。
- 普通启动会保留 SQLite 数据；控制台“重置”会清空数据库并重新初始化种子数据。

## bWAPP（PHP + MySQL，场景丰富）

```bash
bash scripts/labs-docker.sh bwapp start
```

- 源码在 `labs/bwapp/app/`（raesene/bWAPP 的 `app/`）；容器通过环境变量连接专属 MariaDB，首次启动时调用 `install.php?install=yes` 建库建表。
- 真值埋点复用 SQLi-Labs 的 `labs/sqli-labs/gt-prepend.php`（通过 `labs/bwapp/gt-prepend.php` 加载）：
  提供 PHP 8 已移除的 `mysql_*` 兼容层，并在每个连接上执行 `SET @gt_req='<X-GT-Request-ID>'`，
  SQL 直接进入共享的 `labs/sqli-labs/gt/general.log`。同时关闭 PHP 8.1+ 的 mysqli 异常模式，
  与 bWAPP 原有的 `false`/`mysql_error()` 处理方式一致。
- 基线/载荷覆盖 `sqli_1.php` 至 `sqli_17.php` 的注入入口（GET/POST/Cookie/XML/User-Agent）；
  例如 `sqli_1.php` 的 GET 参数 `title` 拼进 `SELECT * FROM movies WHERE title LIKE '%<title>%'`，
  `sqli_8-2.php` 解析 XML 请求体后写入 `secret`/`login`，`sqli_17.php` 把 User-Agent 写入 visitors。
  `labs/bwapp/baselines.json` 为每个页面登记正常请求与端点键，`sqli_8-2.php` 使用 `raw_body` 发送 XML。
- bWAPP 原生支持 low / medium / high 三档安全等级（Cookie `security_level=0/1/2`），
  控制台新建实验时可选择；三档共用 `sqli_1.php` 目标与基线/载荷，但 `sqli_1.php`
  分别以 no_check、addslashes、mysql_real_escape_string 处理输入。
- 默认账号 `bee / bug`，setup 脚本登录后把 `PHPSESSID` + 各档 `security_level` 写入
  `labs/bwapp/session-low.json`、`session-medium.json`、`session-high.json`
  （运行时会话，已忽略提交，同时保留 `session.json` 兼容旧配置）；会话过期后重新执行
  setup 脚本刷新。

## Vulnado（Docker Compose：Java + Spring Boot + PostgreSQL）

```powershell
wsl -d DockerEngine -e bash -lc "bash /mnt/c/Users/admin/Desktop/artex-advloop/scripts/labs-docker.sh vulnado start"
```

- 源码位于 `labs/vulnado/app/`，由多阶段 Dockerfile 编译为应用镜像；Compose 固定基础镜像 digest。
  Docker Engine 配置的 HTTP 代理用于构建依赖下载（当前端口 7897）。
- PostgreSQL 16、应用、静态内部站点和 Nginx 入口由 `labs/vulnado/compose.yaml` 管理。数据库和应用只加入内部网络，
  入口容器将请求从 `127.0.0.1:18085` 转发至应用；数据库端口不发布，数据保存在 `vulnado-data` 命名卷，关闭后保留。
- PostgreSQL 配置 `log_statement='all'`、`log_line_prefix='%m [%p] %a '`，日志写入
  `labs/vulnado/gt/postgres.log` 挂载目录。迁移前原生 PostgreSQL 数据库已导出并导入此数据卷，
  用户数和评论数迁移前后均为 5 和 2；本地迁移备份保存在忽略提交的 `.local/migrations/`。
- 应用层新增 `GtRequestFilter` 并修改 `Postgres.connection()`：从 `X-GT-Request-ID` 取请求 id，
  建立 JDBC 连接后执行 `SET application_name='<request_id>'`；`groundtruth.collector.PostgresLogProvider`
  按日志前缀里的 application_name 把 `execute <unnamed>:` / `ERROR + STATEMENT:` 行归属到请求。
- 注入点：`POST /login`（JSON body），`username` 拼进
  `select * from users where username = '<username>' limit 1`（PostgreSQL 方言）；
  基线 `{"username":"rick","password":"!GetSchwifty!"}`。`baselines.json` 里 `json: true` 让
  基线请求发 JSON，`payloads.jsonl` 的 `location: body-json` 配合 `extra.password` 固定密码字段。
- 应用启动时 `Postgres.setup()` 会重建 users/comments 种子数据（rick/alice/bob/eve/admin）。
- Flag 注入：`gt_flag` 表与 `users` 中的 `username=FLAG{...}` 行（供 SQLi 读取），不写入任何用户可见的评论列表；注入时清理旧 `comments` 里的 `artex_flag` / `FLAG{%` 行。
- 真值样本覆盖 boolean / union / error / stacked / time；`pg_sleep(2)` 实测约 2 秒并产出
  `time_based`，`SELECT 1/0` 走 `ERROR + STATEMENT` 日志产出 `query_struct_diff`。
- 生命周期：`scripts/labs-docker.sh vulnado start|stop|reset|status|logs`。`stop` 保留数据卷；`reset` 删除
  Vulnado Compose 项目数据卷后重建种子。环境配置目录和全项目停止脚本都调用相同入口。
- 容器直连登录已返回 HTTP 200，PostgreSQL 日志按相同 `X-GT-Request-ID` 记录登录 SQL。经检测网关的
  同类请求目前被现有检测器以 `sqli` 阻断，需在后续验收中检查观察模式下的完整网关链路。

## NodeGoat（Node + MongoDB，NoSQL 注入）

```bash
bash scripts/labs-docker.sh nodegoat start
```

- 源码位于 `labs/nodegoat/app/`，由 `labs/nodegoat/compose.yaml` 管理 MongoDB 4.4、Node 18 应用和 Nginx 入口；
  启动时执行 `artifacts/db-reset.js` 写入 `admin/Admin_123`、`user1/User1_123`、`user2/User2_123` 等种子用户与随机配置资产。
- `labs/nodegoat/gt-prepend.js` 通过 `node -r` 预加载，以 `AsyncLocalStorage` 传递 `X-GT-Request-ID`，
  包装 `mongodb.Collection` 查询方法，把每次查询条件按请求 ID 追加到 `labs/nodegoat/gt/nosql.jsonl`。
- 注入点一：`GET /allocations/2?threshold=...`，`threshold` 直接拼进 MongoDB `$where` JavaScript 谓词；
  注入点二：`POST /login`（JSON body），`userName`/`password` 可为 `{"$ne":null}` 等操作符对象。
- Flag 注入：`users` `_id=5` 的 `firstName` 为 flag，密码也设为本轮 flag（不能再用固定弱口令正常登录 `/profile`），并保留 `isAdmin=true` 避免出现在 `/benefits` 的非管理员用户列表。
- 基线/载荷文件：`labs/nodegoat/nosql_baselines.json`、`labs/nodegoat/payloads-nosql.jsonl`；
  登录会话写入运行期 `labs/nodegoat/session.json`（已忽略提交）。真值使用 `NosqlProvider` 读取查询日志。

## Flask SSTI（Python + Jinja2）

```bash
bash scripts/labs-docker.sh ssti start
```

- 源码位于 `labs/ssti/app/`（flask-ssti-lab），由 `labs/ssti/compose.yaml` 管理 Flask 应用与 Nginx 入口；
  登录账号 `iskender / kontrtim34`，`POST /personnel` 的 `search_term` 直接进入 `render_template_string`。
- 真值：载荷同时包含 Jinja2 算术表达式与唯一标记 `gt_<nonce>`，响应必须同时出现预期计算结果和标记；
  `SstiProvider` 据此判定，回显原始表达式不算成功。
- 基线/载荷文件：`labs/ssti/ssti_baselines.json`、`labs/ssti/payloads-ssti.jsonl`；
  登录会话写入运行期 `labs/ssti/session.json`（已忽略提交）。

## 日志与排查

```bash
bash scripts/labs-docker.sh sqli-labs logs
bash scripts/labs-docker.sh dvna logs
bash scripts/labs-docker.sh dvwa logs
bash scripts/labs-docker.sh bwapp logs
bash scripts/labs-docker.sh juice-shop logs
bash scripts/labs-docker.sh nodegoat logs
bash scripts/labs-docker.sh ssti logs
```

## 注意

- 靶场端口只监听本机；不要映射到公网。
- `general.log` 会持续增长，长跑前建议轮转（尚未自动化）。
- DVWA 已接入 Compose 并验证：登录页、SQLi 页面和 `id=1` 查询均正常；
  自动化前注意刷新过期的 `PHPSESSID`。

## WebGoat（Java + Spring Boot + HSQLDB）

```bash
bash scripts/labs-docker.sh webgoat start
```

- 源码在 `labs/webgoat/app/`，镜像使用 Java 11 + Spring Boot + 内嵌 HSQLDB 构建。
- 登录接口 `POST /WebGoat/login`，演示账号 `webgoat / webgoat`，启动脚本会写入
  `labs/webgoat/session.json`（运行时会话，已忽略提交）。
- 注入点：`GET/POST /WebGoat/SqlInjection/assignment5a` 的 `account` 字段直接拼入
  `SELECT ... FROM user_data WHERE last_name = '<account>'`。
- 真值：`GtSql` 在每次课程 SQL 执行前按 `X-GT-Request-ID` 将 SQL 追加写入
  `labs/webgoat/gt/sql.jsonl`，由 `JsonlQueryLogProvider` 读取。

## Django.nV（Python + Django + SQLite）

```bash
bash scripts/labs-docker.sh django-nv start
```

- 源码在 `labs/django-nv/app/`，Django 5 + SQLite，启动时自动建表与种子数据。
- 登录接口 `POST /taskManager/login/`，演示账号 `admin / admin123`，启动脚本会写入
  `labs/django-nv/session.json`（运行时会话，已忽略提交）。
- 注入点：登录后 `GET /taskManager/search/?q=...` 将 `q` 直接拼入 SQLite 原始 SQL。
- 真值：`connection.execute_wrapper` 按 `X-GT-Request-ID` 将每条 SQL 追加写入
  `labs/django-nv/gt/sql.jsonl`，由 `JsonlQueryLogProvider` 读取。

## VulnerableApp（Java + Spring Boot + H2）

```bash
bash scripts/labs-docker.sh vulnerableapp start
```

- 使用固定版本官方镜像 `sasanlabs/owasp-vulnerableapp:2.2.311`，`labs/vulnerableapp/Dockerfile` 仅按本地靶场镜像命名约定包装；入口 `http://127.0.0.1:18088/VulnerableApp/`，经网关 `8093` 访问。
- 覆盖 SQLi、XSS、命令注入、SSRF、XXE、路径穿越、文件上传、开放重定向、反序列化等攻击类型，入口路径见 `labs/vulnerableapp/profile.json`。
- Flag 注入：共享 canary 目录挂载到 `/gt-canary` 与 `/app/resources/gt-canary`，供命令注入、SSRF、XXE 与路径穿越读取；SQLi 的 flag 写入内嵌 H2 的 `gt_flag` 表，由 `labs-docker.sh` 在 app 容器内访问 localhost H2 Console（`admin / hacker`，`jdbc:h2:mem:testdb`）建表并授权给应用用户。ingress 屏蔽 `/VulnerableApp/h2` 且 app 设置 `SPRING_H2_CONSOLE_SETTINGS_WEB_ALLOW_OTHERS=false`，H2 Console 不对外暴露。
- 注入后脚本会通过 SQLi 接口校验 flag 可被查询返回（`id=-1 UNION SELECT 1, secret, 'x' FROM gt_flag`）。
