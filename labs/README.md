# 靶场

六个已接入的靶场都以 **WSL 原生方式**运行（PHP/Node/Java + MariaDB/SQLite/PostgreSQL），不依赖 Docker 镜像：
本机到 Docker Hub 的层下载长期停在 ~30KB/s，镜像拉取不可用。

| 靶场 | 地址 | 运行方式 | 网关端口 |
| --- | --- | --- | --- |
| SQLi-Labs | http://localhost:18080 | WSL 内 `php -S` + MariaDB 10.11 | 8080 |
| DVNA | http://localhost:18082 | WSL 内 Node 18 + MariaDB 10.11 | 8081 |
| DVWA | http://localhost:18081 | WSL 内 `php -S` + MariaDB 10.11 | 8082 |
| Juice Shop | http://localhost:18083 | WSL 内 Node 18 + SQLite | 8083 |
| bWAPP | http://localhost:18084 | WSL 内 `php -S` + MariaDB 10.11 | 8084 |
| Vulnado | http://localhost:18085 | WSL 内 Java 11 + Spring Boot + PostgreSQL 16 | 8085 |

六个靶场的应用本体都在仓库 `labs/<lab>/app/` 中（SQLi-Labs、DVNA、DVWA、bWAPP、Vulnado 为源码，
Juice Shop 为官方 release 应用目录），纳入 git 管理；运行时由 setup 脚本复制到
WSL 的 `/opt/artex-labs/` 下（`/mnt/c` 的 9p 不适合运行带 `node_modules` 的应用）。

## 配置化与候选靶场

所有靶场（含尚未接入的候选靶场）统一登记在 [`labs/catalog.json`](catalog.json)，
每条记录包含 `enabled`、技术栈、数据库、场景、网关端口与真值接入方式。
候选靶场默认 `"enabled": false`，在做对应实验时再启用：

- 控制台「环境与设置 → 候选靶场」点击「启用/关闭」（状态保存在 `.local/labs.json`）；
- 或临时设置环境变量 `LABS_ENABLED="juice-shop,bwapp"`（只影响本次进程）；
- 或修改 `labs/catalog.json` 中的 `"enabled": true` 后重启控制台。

候选靶场推荐清单、数据库多样性与接入步骤见
[`docs/lab-candidates.md`](../docs/lab-candidates.md)。

每个靶场一个网关端口：ARTEX 通过 IP 访问靶场，Host 头无法用来选上游，
所以用端口区分，避免串流。

## 启动 / 重配

```powershell
wsl -d DockerEngine -e bash -lc "bash /mnt/c/Users/admin/Desktop/artex-advloop/scripts/setup-sqli-labs-native.sh"
```

脚本会：
1. 写入 PHP `auto_prepend_file`（`labs/sqli-labs/gt-prepend.php`）。
2. 配置 MariaDB `general_log` 输出到 `labs/sqli-labs/gt/general.log`。
3. 初始化 `security` / `challenges` 库（13 条种子用户）。
4. 启动 `php -S 0.0.0.0:18080`（4 worker）。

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

```powershell
wsl -d DockerEngine -e bash -lc "bash /mnt/c/Users/admin/Desktop/artex-advloop/scripts/setup-dvna-native.sh"
```

- 源码在 `labs/dvna/app/`，运行时复制到 WSL 的 `/opt/artex-labs/dvna-app`
  （`/mnt/c` 是 9p，npm 在那里会写坏大文件）。
- `labs/dvna/gt-prepend.js` 用 `node -r` 预加载：从 `X-GT-Request-ID` 取请求 id，
  包住每个 express 路由层建立上下文，再包住 mysql2 的 `Connection.query`，
  在每条 SQL 前执行 `SET @gt_req`。
- `labs/dvna/gt-shims.js` 提供 bcryptjs 与 libxmljs 垫片（原生模块无法编译）。
- 首次运行会种一个 `admin@example.com / admin123` 账号，并把登录 cookie 写入
  `labs/dvna/session.json`，供基线/回放使用。

注入点：`POST /app/usersearch`，字段 `login`，拼进
`SELECT name,id FROM Users WHERE login='<input>'`。

## DVWA（PHP + MySQL，难度阶梯）

```powershell
wsl -d DockerEngine -e bash -lc "bash /mnt/c/Users/admin/Desktop/artex-advloop/scripts/setup-dvwa-native.sh all"
```

- 源码在 `labs/dvwa/app/`（`digininja/DVWA`，官方镜像已不可用）。
- 脚本首次启动时建库，之后保留已有 DVWA 数据；登录 `admin/password` 后把同一登录会话和不同的 security cookie 写到
  `labs/dvwa/session-low.json`、`session-medium.json`、`session-high.json`。
  PHPSESSID 会过期；过期后重新执行 setup 脚本或重新登录刷新会话，再跑自动化 campaign。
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

```powershell
wsl -d DockerEngine -e bash -lc "bash /mnt/c/Users/admin/Desktop/artex-advloop/scripts/setup-juice-shop-native.sh"
```

- 应用本体在仓库 `labs/juice-shop/app/`（官方 v17.3.0 Linux release 包内容，已编译的 `build/`、
  前端产物、TS 源码与种子数据；不含 `node_modules`）。
- 脚本每次启动把 `labs/juice-shop/app/` rsync 到运行目录 `/opt/artex-labs/juice-shop`；
  `node_modules` 复用已有运行目录或官方 release 解压目录（缺失时才下载 release 包），
  避开 devDependencies 里的 GitHub git 依赖和 `npm install`。
- release 的原生模块（`libxmljs`、`sqlite3`）按官方 Node 18 ABI 编译；脚本会自动把官方
  Node 18.20.4 安装到 `/opt/artex-labs/node18` 并用它启动（WSL 自带的 node 18.19.1 ABI 不匹配）。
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
- 重启会清空 SQLite 库并重新初始化种子数据。

## bWAPP（PHP + MySQL，场景丰富）

```powershell
wsl -d DockerEngine -e bash -lc "bash /mnt/c/Users/admin/Desktop/artex-advloop/scripts/setup-bwapp-native.sh"
```

- 源码在 `labs/bwapp/app/`（raesene/bWAPP master 的 `app/`），仓库内 `admin/settings.php` 已指向本地库
  `127.0.0.1` / `bwapp` / `bwapp` / `bWAPP`；setup 脚本首次启动时调用 `install.php?install=yes` 建库建表。
- 真值埋点复用 SQLi-Labs 的 `labs/sqli-labs/gt-prepend.php`（通过 `labs/bwapp/gt-prepend.php` 加载）：
  提供 PHP 8 已移除的 `mysql_*` 兼容层，并在每个连接上执行 `SET @gt_req='<X-GT-Request-ID>'`，
  SQL 直接进入共享的 `labs/sqli-labs/gt/general.log`。同时关闭 PHP 8.1+ 的 mysqli 异常模式，
  与 bWAPP 原有的 `false`/`mysql_error()` 处理方式一致。
- `sqli_1.php` 的 GET 参数 `title` 拼进 `SELECT * FROM movies WHERE title LIKE '%<title>%'`；
  基线 `title=Iron&action=search`，`labs/bwapp/payloads.jsonl` 预置 boolean / union / error /
  stacked / time 样本（`Iron%' ...` 保证查询命中行，`SLEEP(2)` 可被测量到）。
- 默认账号 `bee / bug`（低安全级别 `security_level=0`），setup 脚本登录后把
  `PHPSESSID` + `security_level` 写入 `labs/bwapp/session.json`（运行时会话，已忽略提交）；
  会话过期后重新执行 setup 脚本刷新。

## Vulnado（Java + Spring Boot + PostgreSQL）

```powershell
wsl -d DockerEngine -e bash -lc "bash /mnt/c/Users/admin/Desktop/artex-advloop/scripts/setup-vulnado-native.sh"
```

- 源码在 `labs/vulnado/app/`（ScaleSec/vulnado，Java 8 工程，用 JDK 11 + Maven 在 WSL 的
  `/opt/artex-labs/vulnado-build` 编译，不在 `/mnt/c` 上编译；`target/` 不提交）。
- 脚本会检查并安装 `openjdk-11-jdk maven postgresql`，配置 PostgreSQL 16 的
  `log_statement='all'`、`log_line_prefix='%m [%p] %a '`，日志写到 `labs/vulnado/gt/postgres.log`
  （`logging_collector=on`，脚本启动时会 rotate/truncate）。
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

## 日志与排查

```powershell
wsl -d DockerEngine -e bash -lc "tail -n 30 /mnt/c/Users/admin/Desktop/artex-advloop/labs/sqli-labs/gt/general.log"
wsl -d DockerEngine -e bash -lc "tail -n 30 /tmp/php-labs.log"
```

## 注意

- 靶场端口只监听本机；不要映射到公网。
- `general.log` 会持续增长，长跑前建议轮转（尚未自动化）。
- DVWA 已原生接入并验证：登录页、SQLi 页面和 `id=1` 查询均正常；
  自动化前注意刷新过期的 `PHPSESSID`。
