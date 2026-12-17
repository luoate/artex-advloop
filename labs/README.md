# 靶场

六个已接入靶场全部通过 Docker Compose 运行。每个靶场使用单独的 Compose 项目、内部网络和数据卷，并由本机 Nginx 入口发布 HTTP 服务；数据库端口不暴露到宿主机。

| 靶场 | 地址 | 运行方式 | 网关端口 |
| --- | --- | --- | --- |
| SQLi-Labs | http://127.0.0.1:18080 | PHP + 独立 MariaDB 容器 | 8080 |
| DVNA | http://127.0.0.1:18082 | Node 18 + 独立 MariaDB 容器 | 8081 |
| DVWA | http://127.0.0.1:18081 | PHP + 独立 MariaDB 容器 | 8082 |
| Juice Shop | http://127.0.0.1:18083 | 官方 Node 18 release + SQLite 命名卷 | 8083 |
| bWAPP | http://127.0.0.1:18084 | PHP + 独立 MariaDB 容器 | 8084 |
| Vulnado | http://127.0.0.1:18085 | Java + 独立 PostgreSQL 容器 | 8085 |

应用代码位于仓库 `labs/<lab>/app/`；
SQLi-Labs、DVNA、DVWA、bWAPP、Vulnado 从源码构建，Juice Shop 使用官方发布包并叠加真值采集代码。
`scripts/labs-docker.sh` 是六个靶场统一的生命周期入口。Vulnado 保留自己的 Compose 文件、Dockerfile 和 PostgreSQL 服务，以维持单靶场隔离。迁移备份在忽略提交的 `.local/migrations/`。

## 配置化与候选靶场

所有靶场（含尚未接入的候选靶场）统一登记在 [`labs/catalog.json`](catalog.json)，
记录包含技术栈、数据库、场景、网关端口与真值接入方式。所有靶场服务默认关闭。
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

六个靶场都使用相同命令结构。启动会等待应用和入口健康检查。普通关闭保留命名卷，重置会删除指定靶场的数据卷后重新初始化并启动。首次运行会导入迁移前保存的 SQL/SQLite 快照。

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
- 注入点 `GET /vulnerabilities/sqli/?id=...&Submit=Submit`（low）；
  medium 档页面改为 POST、且引号被转义，用数字型 payload，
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
- 注入点：`GET /rest/products/search?q=`，`q` 直接拼进
  `SELECT * FROM Products WHERE ((name LIKE '%<q>%' ...))`（SQLite 语法，注释用 `-- `，
  注意原文有两层括号，curated payload 里用 `'))-- ` 闭合）。
- 基线 `q=apple`；`labs/juice-shop/payloads.jsonl` 预置 boolean / union / error / stacked / time 样本。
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
- `sqli_1.php` 的 GET 参数 `title` 拼进 `SELECT * FROM movies WHERE title LIKE '%<title>%'`；
  基线 `title=Iron&action=search`，`labs/bwapp/payloads.jsonl` 预置 boolean / union / error /
  stacked / time 样本（`Iron%' ...` 保证查询命中行，`SLEEP(2)` 可被测量到）。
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
- 真值样本覆盖 boolean / union / error / stacked / time；`pg_sleep(2)` 实测约 2 秒并产出
  `time_based`，`SELECT 1/0` 走 `ERROR + STATEMENT` 日志产出 `query_struct_diff`。
- 生命周期：`scripts/labs-docker.sh vulnado start|stop|reset|status|logs`。`stop` 保留数据卷；`reset` 删除
  Vulnado Compose 项目数据卷后重建种子。环境配置目录和全项目停止脚本都调用相同入口。
- 容器直连登录已返回 HTTP 200，PostgreSQL 日志按相同 `X-GT-Request-ID` 记录登录 SQL。经检测网关的
  同类请求目前被现有检测器以 `sqli` 阻断，需在后续验收中检查观察模式下的完整网关链路。

## 日志与排查

```bash
bash scripts/labs-docker.sh sqli-labs logs
bash scripts/labs-docker.sh dvna logs
bash scripts/labs-docker.sh dvwa logs
bash scripts/labs-docker.sh bwapp logs
bash scripts/labs-docker.sh juice-shop logs
```

## 注意

- 靶场端口只监听本机；不要映射到公网。
- `general.log` 会持续增长，长跑前建议轮转（尚未自动化）。
- DVWA 已接入 Compose 并验证：登录页、SQLi 页面和 `id=1` 查询均正常；
  自动化前注意刷新过期的 `PHPSESSID`。
