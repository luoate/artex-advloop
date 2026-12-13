# 靶场

三个靶场都以 **WSL 原生方式**运行（PHP/Node + MariaDB），不依赖 Docker 镜像：
本机到 Docker Hub 的层下载长期停在 ~30KB/s，镜像拉取不可用。

| 靶场 | 地址 | 运行方式 | 网关端口 |
| --- | --- | --- | --- |
| SQLi-Labs | http://localhost:18080 | WSL 内 `php -S` + MariaDB 10.11 | 8080 |
| DVNA | http://localhost:18082 | WSL 内 Node 18 + MariaDB 10.11 | 8081 |
| DVWA | http://localhost:18081 | WSL 内 `php -S` + MariaDB 10.11 | 8082 |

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
wsl -d DockerEngine -e bash -lc "bash /mnt/c/Users/admin/Desktop/artex-advloop/scripts/setup-dvwa-native.sh low"
wsl -d DockerEngine -e bash -lc "bash /mnt/c/Users/admin/Desktop/artex-advloop/scripts/setup-dvwa-native.sh medium"
```

- 源码在 `labs/dvwa/app/`（`digininja/DVWA`，官方镜像已不可用）。
- 脚本会建库、跑 `setup.php`、登录 `admin/password`，并把 session cookie 写到
  `labs/dvwa/session-<level>.json`（每个难度一份，互不覆盖）。
  PHPSESSID 会过期；过期后重新执行 setup 脚本或重新登录刷新会话，再跑自动化 campaign。
- 真值埋点改在 `dvwaDatabaseConnect()` 一处，连上后执行 `SET @gt_req`。
- 注入点 `GET /vulnerabilities/sqli/?id=...&Submit=Submit`（low）；
  medium 档页面改为 POST、且引号被转义，用数字型 payload，
  控制台里选 `dvwa-medium` 这个 profile。
- 注入 SQL 与另一条 `SELECT COUNT(*)` 同页出现，所以基线按"整页查询集合"比对，
  不会把 COUNT 误当注入。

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
