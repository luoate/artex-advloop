#!/usr/bin/env bash
# ============================================================================
# 靶场 Docker Compose 生命周期管理脚本（在 WSL 内运行）
# ----------------------------------------------------------------------------
# 用途：
#   统一构建、启动、停止、重置、查看状态和日志十一个 Docker 化靶场：
#   sqli-labs、dvna、dvwa、juice-shop、bwapp、vulnado、nodegoat、ssti、webgoat、django-nv、vulnerableapp。
#   每个靶场位于 labs/<lab-id>/compose.yaml，Compose 项目名固定为 artex-<lab-id>，
#   宿主端口统一绑定 127.0.0.1，通过 nginx ingress 暴露给检测网关：
#     sqli-labs -> 18080（路径 /Less-1/?id=1）
#     dvwa      -> 18081（/login.php）
#     dvna      -> 18082（/login）
#     juice-shop-> 18083（/rest/products/search?q=apple）
#     bwapp     -> 18084（/login.php）
#     vulnado   -> 18085（/client/login.html）
#     nodegoat  -> 18089（/login）
#     ssti      -> 18090（/health）
#     webgoat   -> 18091（/health）
#     django-nv -> 18092（/health）
#     vulnerableapp -> 18088（/VulnerableApp/）
#
# 用法：
#   scripts/labs-docker.sh <lab-id> <build|start|stop|reset|clear-task-state|status|logs [行数]>
#   scripts/labs-docker.sh <lab-id> inject-flag <FLAG{16位小写hex}> [db,file,template]
#
# 执行环境与依赖：
#   - WSL 发行版 DockerEngine 中的 Docker Engine + Compose v2（docker compose）；
#   - 可选代理：环境变量 DOCKER_BUILD_PROXY，或读取 docker info 的 HTTPProxy；
#     用于 BuildKit 构建时传入 HTTP_PROXY/HTTPS_PROXY/NO_PROXY 构建参数；
#   - curl、sed、awk、sha256sum、mktemp、docker volume 等常用工具；
#   - 控制台/CLI 通过 labs/<lab>/session*.json 使用已登录会话 Cookie。
#
# 副作用：
#   - 构建镜像并加载 labs 目录中的 Compose 定义；
#   - 创建/复用命名数据卷（artex-sqli-labs-data、artex-dvna-data、artex-dvwa-data、
#     artex-bwapp-data、artex-juice-shop-data、vulnado 内置卷）；
#   - 写入各靶场 gt/ 日志目录与 session*.json 会话文件；
#   - 启动前会清理旧的通用日志目录权限（chmod 777 gt）以便容器内 MySQL/应用写入。
#   失败时由于 set -euo pipefail 立即退出；reset 会彻底删除数据卷后重建。
# ============================================================================
set -euo pipefail

# 定位项目根目录。
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# 第一个参数：靶场 ID；第二个参数：动作，默认 status。
LAB_ID="${1:-}"
ACTION="${2:-status}"
FLAG_VALUE="${3:-}"
# 可选的 flag 注入落点：db / file / template 的逗号分隔列表；为空时按靶场全部落点注入。
FLAG_TARGETS="${4:-}"
COMPOSE_FILE="$ROOT/labs/$LAB_ID/compose.yaml"
# Compose 项目名与容器/网络隔离前缀。
PROJECT="artex-$LAB_ID"
# 本地构建缓存目录（保存镜像构建指纹与 Juice Shop 官方 release 包）。
CACHE_DIR="$ROOT/.local/migrations"
# 根据靶场 ID 设置就绪探测路径与镜像名；未知靶场直接报用法错误。
case "$LAB_ID" in
  sqli-labs) READY_PATH="/Less-1/?id=1"; IMAGE="artex/sqli-labs:pilot" ;;
  dvna) READY_PATH="/login"; IMAGE="artex/dvna:pilot" ;;
  dvwa) READY_PATH="/login.php"; IMAGE="artex/dvwa:pilot" ;;
  bwapp) READY_PATH="/login.php"; IMAGE="artex/bwapp:pilot" ;;
  juice-shop) READY_PATH="/rest/products/search?q=apple"; IMAGE="artex/juice-shop:17.3.0-pilot" ;;
  vulnado) READY_PATH="/client/login.html"; IMAGE="artex/vulnado:pilot" ;;
  nodegoat) READY_PATH="/login"; IMAGE="artex/nodegoat:pilot" ;;
  ssti) READY_PATH="/health"; IMAGE="artex/ssti-lab:pilot" ;;
  webgoat) READY_PATH="/health"; IMAGE="artex/webgoat:pilot" ;;
  django-nv) READY_PATH="/health"; IMAGE="artex/django-nv:pilot" ;;
  vulnerableapp) READY_PATH="/VulnerableApp/"; IMAGE="artex/vulnerableapp:pilot" ;;
  *) echo "unsupported lab id: $LAB_ID" >&2; exit 2 ;;
esac
# 记录上次构建所用源码指纹，源码未变化时跳过构建以缩短靶场启动耗时。
BUILD_STAMP="$CACHE_DIR/.build-stamp-$LAB_ID"

# 确认 Compose 文件存在，否则无法继续。
if [[ ! -f "$COMPOSE_FILE" ]]; then
  echo "missing Compose file: $COMPOSE_FILE" >&2
  exit 1
fi

# 统一的 docker compose 调用封装，固定项目名和 Compose 文件，避免污染默认项目。
compose() {
  docker compose --project-name "$PROJECT" --file "$COMPOSE_FILE" "$@"
}

# 确保共享网络 advloop 存在：各靶场 ingress 以 external 方式加入该网络，
# 供统一 Compose 栈中的网关按服务别名访问；根目录 compose.yaml / advloop up 也会创建它。
if ! docker network inspect advloop >/dev/null 2>&1; then
  docker network create advloop >/dev/null
fi

# WSL 内 Docker 的 host-gateway 指向 docker0 网关，而宿主 OAST 监听在 Windows 侧
# （WSL 默认网关可达）。若 gateway 的 OAST 端口未监听而默认网关可达，用 socat 做端口转发，
# 让容器通过 host.docker.internal:<port> 回调到宿主 OAST 收集器。
ensure_oast_relay() {
  local port="${ARTEX_OAST_PORT:-8099}"
  local host_gw default_gw
  host_gw="$(docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}' 2>/dev/null || true)"
  [[ -n "$host_gw" ]] || return 0
  if timeout 1 bash -c "</dev/tcp/$host_gw/$port" 2>/dev/null; then
    return 0
  fi
  grep -qi microsoft /proc/version 2>/dev/null || return 0
  default_gw="$(ip route show default 2>/dev/null | awk '{print $3; exit}')"
  [[ -n "$default_gw" && "$default_gw" != "$host_gw" ]] || return 0
  timeout 1 bash -c "</dev/tcp/$default_gw/$port" 2>/dev/null || return 0
  command -v socat >/dev/null 2>&1 || return 0
  if command -v systemd-run >/dev/null 2>&1 && systemctl is-system-running >/dev/null 2>&1; then
    systemd-run --unit="artex-oast-relay-$port" --collect \
      "$(command -v socat)" "TCP-LISTEN:$port,bind=$host_gw,reuseaddr,fork" "TCP:$default_gw:$port" \
      >/dev/null 2>&1 || true
  else
    nohup socat "TCP-LISTEN:$port,bind=$host_gw,reuseaddr,fork" "TCP:$default_gw:$port" >/dev/null 2>&1 &
    disown 2>/dev/null || true
  fi
}
ensure_oast_relay || true

# 构建靶场镜像：
# - 若存在 PROXY_URL，则给 Docker BuildKit 传入 HTTP_PROXY/HTTPS_PROXY/NO_PROXY 构建参数，
#   解决 BuildKit 无法自动继承 dockerd 代理的问题（NO_PROXY 包含 db/internal-site 等服务名）；
# - vulnado：直接 Docker BuildKit 构建名为 vulnado 的服务；
# - 其他靶场（sqli-labs/dvna/dvwa/bwapp 使用 ../php-labs/Dockerfile；juice-shop 使用本地源）：
#   构建 app 服务。
build_app() {
  # 构建代理地址：优先 DOCKER_BUILD_PROXY，否则读取当前 Docker 守护进程配置的 HTTPProxy。
  # 仅在需要构建时才查询 docker info，跳过构建的启动流程不再承担这次调用耗时。
  local PROXY_URL="${DOCKER_BUILD_PROXY:-$(docker info --format '{{.HTTPProxy}}' 2>/dev/null || true)}"
  # 构造通用服务（app/vulnado）的代理构建参数。
  local proxy_args=()
  if [[ -n "$PROXY_URL" ]]; then
    proxy_args=(--build-arg "HTTP_PROXY=$PROXY_URL" --build-arg "HTTPS_PROXY=$PROXY_URL" --build-arg "NO_PROXY=localhost,127.0.0.1,db,internal-site")
  fi
  # vulnado 使用独立 Dockerfile（Spring Boot + Maven 构建），只需构建其自身服务。
  if [[ "$LAB_ID" == vulnado ]]; then
    DOCKER_BUILDKIT=1 compose build "${proxy_args[@]}" vulnado
    return
  fi

  local base_args=()
  local build_status=0
  # Juice Shop 特殊处理：需要预先准备官方 Linux release 包（用于 node_modules）和固定 Node 基础镜像。
  if [[ "$LAB_ID" == juice-shop ]]; then
    local archive_name="juice-shop-17.3.0_node18_linux_x64.tgz"
    # 缓存文件来自 GitHub Release 下载。
    local cache_archive="$CACHE_DIR/$archive_name"
    local context_archive="$ROOT/labs/juice-shop/docker/$archive_name"
    # 固定 SHA-256，确保下载的官方包未被篡改/损坏。
    local archive_hash="acc8c4289763d7bd6d9554ccbfbd8513b2bc93b0f61d3db2e0c0a708dd932469"
    mkdir -p "$CACHE_DIR" "$ROOT/labs/juice-shop/docker"
    if [[ ! -s "$cache_archive" ]]; then
      # 从 GitHub Release 下载；如配置了 PROXY_URL 则通过 curl --proxy 走代理。
      local curl_proxy=()
      if [[ -n "$PROXY_URL" ]]; then curl_proxy=(--proxy "$PROXY_URL"); fi
      curl -fL --retry 3 --max-time 600 "${curl_proxy[@]}" \
        "https://github.com/juice-shop/juice-shop/releases/download/v17.3.0/$archive_name" \
        -o "$cache_archive"
    fi
    # 校验归档哈希；不匹配时 sha256sum -c 会失败并终止脚本。
    echo "$archive_hash  $cache_archive" | sha256sum -c - >/dev/null
    # 复制到 Docker 构建上下文供 Dockerfile COPY，构建完成后会删除该临时副本。
    cp "$cache_archive" "$context_archive"

    # 固定基础镜像 digest（node:18.20.4-bookworm-slim），缺失时拉取；
    # 再打上本地别名 artex-local/node-base:18.20.4，并通过 NODE_BASE 构建参数传给 Dockerfile，
    # 使离线/代理环境下的构建尽量复用本地镜像，避免 Dockerfile 内重复拉取。
    local source_image="node:18.20.4-bookworm-slim@sha256:f6c7e369acbef53d868ea2bda4a6e3bf4c2cdeda683f12a989211d0fbec7f8c4"
    local local_base="artex-local/node-base:18.20.4"
    if ! docker image inspect "$source_image" >/dev/null 2>&1; then
      docker pull "$source_image"
    fi
    if ! docker image inspect "$local_base" >/dev/null 2>&1; then
      docker image tag "$source_image" "$local_base"
    fi
    base_args+=(--build-arg "NODE_BASE=$local_base")
  fi

  # 最终构建 app 服务；app_proxy_args 与上面的 proxy_args 相同但 NO_PROXY 只列 db。
  local app_proxy_args=()
  if [[ -n "$PROXY_URL" ]]; then
    app_proxy_args=(--build-arg "HTTP_PROXY=$PROXY_URL" --build-arg "HTTPS_PROXY=$PROXY_URL" --build-arg "NO_PROXY=localhost,127.0.0.1,db")
  fi
  # 先记录构建返回码再清理 Juice Shop 临时构建上下文，保证清理动作必定执行，
  # 最后把原始构建状态返回给调用方。
  DOCKER_BUILDKIT=1 compose build \
    "${app_proxy_args[@]}" \
    "${base_args[@]}" \
    app || build_status=$?

  if [[ "$LAB_ID" == juice-shop ]]; then
    rm -f "$context_archive"
  fi
  return "$build_status"
}

# 计算影响镜像内容的源码指纹（路径 + 大小 + 修改时间），只覆盖 Dockerfile 与 COPY 进镜像的文件，
# 避免每次启动都重新读取整个构建上下文。
build_inputs_hash() {
  local paths=()
  case "$LAB_ID" in
    sqli-labs) paths=("$ROOT/labs/php-labs/Dockerfile" "$ROOT/labs/sqli-labs/app") ;;
    dvwa) paths=("$ROOT/labs/dvwa/Dockerfile" "$ROOT/labs/dvwa/app") ;;
    bwapp) paths=("$ROOT/labs/bwapp/Dockerfile" "$ROOT/labs/bwapp/app") ;;
    dvna) paths=("$ROOT/labs/dvna/Dockerfile" "$ROOT/labs/dvna/app" \
      "$ROOT/labs/dvna/gt-prepend.js" "$ROOT/labs/dvna/gt-shims.js" \
      "$ROOT/labs/dvna/gt-seed.js" "$ROOT/labs/dvna/docker-entrypoint.js") ;;
    juice-shop) paths=("$ROOT/labs/juice-shop/Dockerfile" \
      "$ROOT/labs/juice-shop/app/build/server.js" \
      "$ROOT/labs/juice-shop/app/build/models/index.js" \
      "$ROOT/labs/juice-shop/app/models/index.ts" \
      "$ROOT/labs/juice-shop/app/server.ts" \
      "$ROOT/labs/juice-shop/gt-prepend.js" \
      "$ROOT/labs/juice-shop/docker/entrypoint.sh" \
      "$ROOT/labs/juice-shop/docker/juice-shop-17.3.0_node18_linux_x64.tgz") ;;
    vulnado) paths=("$ROOT/labs/vulnado/app") ;;
    nodegoat) paths=("$ROOT/labs/nodegoat/Dockerfile" "$ROOT/labs/nodegoat/app" \
      "$ROOT/labs/nodegoat/gt-prepend.js") ;;
    ssti) paths=("$ROOT/labs/ssti/Dockerfile" "$ROOT/labs/ssti/app") ;;
    webgoat) paths=("$ROOT/labs/webgoat/Dockerfile" "$ROOT/labs/webgoat/app/pom.xml" "$ROOT/labs/webgoat/app/src") ;;
    django-nv) paths=("$ROOT/labs/django-nv/Dockerfile" "$ROOT/labs/django-nv/app") ;;
    vulnerableapp) paths=("$ROOT/labs/vulnerableapp/Dockerfile") ;;
  esac
  {
    local path
    for path in "${paths[@]}"; do
      [[ -e "$path" ]] || continue
      find "$path" -type f -printf '%p %s %T@\n'
    done
  } | sort | sha256sum | awk '{print $1}'
}

# 仅在镜像不存在或源码指纹变化时才构建；强制参数 1 或 ARTEX_FORCE_BUILD=1 时总是构建。
ensure_image() {
  local force="${1:-0}" current_hash
  # 离线部署：镜像已预加载时直接使用，不触发会访问外部网络的构建流程。
  if [[ "${ARTEX_SKIP_IMAGE_BUILD:-0}" == "1" ]]; then
    if docker image inspect "$IMAGE" >/dev/null 2>&1; then
      echo "Offline mode: using preloaded image $IMAGE; skipping build."
      return 0
    fi
    echo "ARTEX_SKIP_IMAGE_BUILD=1 but image $IMAGE is not loaded." >&2
    return 1
  fi
  current_hash="$(build_inputs_hash)"
  if [[ "$force" != "1" && "${ARTEX_FORCE_BUILD:-0}" != "1" ]] \
    && docker image inspect "$IMAGE" >/dev/null 2>&1 \
    && [[ -f "$BUILD_STAMP" ]] \
    && [[ "$(cat "$BUILD_STAMP" 2>/dev/null)" == "$current_hash" ]]; then
    echo "Image $IMAGE is up to date; skipping build."
    return 0
  fi
  build_app
  mkdir -p "$CACHE_DIR"
  printf '%s\n' "$current_hash" > "$BUILD_STAMP"
}

# 准备 ground-truth 日志挂载目录 labs/<lab>/gt：
# 容器内 MySQL/应用可能以非 root 用户写日志，这里尽量放开权限；chmod 失败不阻塞流程。
prepare_gt_directory() {
  mkdir -p "$ROOT/labs/$LAB_ID/gt"
  chmod 777 "$ROOT/labs/$LAB_ID/gt" 2>/dev/null || true
  # Phase 2：共享 canary 目录供命令注入写入/XXE 读取，容器内以非 root 运行需可写。
  mkdir -p "$ROOT/labs/$LAB_ID/gt/canary"
  chmod 777 "$ROOT/labs/$LAB_ID/gt/canary" 2>/dev/null || true
}

# 让宿主控制台用户能读取数据库真值日志：
# MariaDB/PostgreSQL 容器内以非 root 用户创建日志文件（默认 0600/0660），Linux
# 部署时宿主进程与容器 uid 不同会读取失败；数据库就绪后以容器 root 追加其他用户读权限。
fix_gt_log_permissions() {
  if [[ "$LAB_ID" == juice-shop || "$LAB_ID" == nodegoat || "$LAB_ID" == ssti || "$LAB_ID" == webgoat || "$LAB_ID" == django-nv || "$LAB_ID" == vulnerableapp ]]; then
    return
  elif [[ "$LAB_ID" == vulnado ]]; then
    compose exec -T --user 0 db chmod a+r /var/log/postgresql/postgres.log 2>/dev/null || true
    return
  fi
  compose exec -T --user 0 db chmod a+r /var/log/mysql/general.log 2>/dev/null || true
}

# SQLi-Labs 首次启动时初始化两套数据库：
# - security（Less-1..）通过 sql-connections/setup-db.php 创建；
# - challenges 通过 setup-db-challenge.php 创建（表名每次随机生成，需按库内是否存在表判断）；
# 通过分别探测 security.users 与 challenges 库内的表是否存在判断是否需要补种，重复启动不覆盖已有数据。
seed_sqli_labs_if_needed() {
  local count
  count="$(compose exec -T db sh -c 'mariadb -usqli -psqli -Nse "SELECT COUNT(*) FROM security.users"' 2>/dev/null || true)"
  count="${count//[[:space:]]/}"
  if [[ -z "$count" || "$count" == "0" ]]; then
    echo "Creating the SQLi-Labs security database seed."
    compose run --rm --no-deps --workdir /var/www/html/sql-connections --entrypoint php app setup-db.php >/dev/null
  fi
  count="$(compose exec -T db sh -c "mariadb -usqli -psqli -Nse \"SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='challenges' AND table_type='BASE TABLE'\"" 2>/dev/null || true)"
  count="${count//[[:space:]]/}"
  if [[ -z "$count" || "$count" == "0" ]]; then
    echo "Creating the SQLi-Labs challenge database seed."
    compose run --rm --no-deps --workdir /var/www/html/sql-connections --entrypoint php app setup-db-challenge.php >/dev/null
  fi
}

# 准备 Juice Shop 的 SQLite 数据卷：
# - 命名卷 artex-juice-shop-data 挂载到容器内 /juice-shop/persistent；
# - 先创建卷（若不存在），再用临时容器以 root 将卷内文件所有者改为 node:node，
#   因为应用容器以非 root 的 node 用户运行，SQLite 需要写权限。
prepare_juice_data() {
  local volume="artex-juice-shop-data"

  if ! docker volume inspect "$volume" >/dev/null 2>&1; then
    docker volume create "$volume" >/dev/null
  fi

  # 修正数据卷权限；--network none 表示一次性容器不需要网络。
  docker run --rm --network none --user 0:0 \
    -v "$volume:/data" \
    --entrypoint /bin/sh \
    artex/juice-shop:17.3.0-pilot \
    -c 'chown -R node:node /data'
}

# 轮询靶场入口直到返回 HTTP 200（最多 120 次、每次间隔 1 秒，单次 curl 超时 3 秒）。
# 超时后输出 HTTP 状态码、compose ps 与最近 60 行日志到标准错误并返回 1，便于排查启动失败。
# 端口优先使用调用 start_services 时设置的 PORT 变量（18080-18085），缺省回退 18080。
wait_ready() {
  local code=000
  for _ in $(seq 1 600); do
    code="$(curl -sS -o /dev/null -m 3 -w '%{http_code}' "http://127.0.0.1:${PORT:-18080}${READY_PATH}" || true)"
    if [[ "$code" == 200 ]]; then
      echo "$LAB_ID Docker service is ready at http://127.0.0.1:${PORT:-18080}${READY_PATH}"
      return 0
    fi
    sleep 0.2
  done
  echo "$LAB_ID did not become ready (HTTP $code). Container status:" >&2
  compose ps >&2 || true
  compose logs --tail 60 >&2 || true
  return 1
}

# 登录 DVNA 的演示账号 admin@example.com/admin123，提取 connect.sid Cookie 并写入
# labs/dvna/session.json（headers.Cookie 格式）。控制台与 CLI 发送认证基线/重放请求时会读取该文件。
# 使用临时 cookie jar，避免污染用户环境；登录失败未返回 Cookie 时返回 1。
refresh_dvna_session() {
  local jar sid
  jar="$(mktemp)"
  curl -sS -o /dev/null -c "$jar" -b "$jar" -X POST \
    "http://127.0.0.1:18082/login" \
    -d 'username=admin@example.com&password=admin123'
  sid="$(awk '$6=="connect.sid"{print $7}' "$jar" | tail -1)"
  rm -f "$jar"
  if [[ -z "$sid" ]]; then echo "DVNA login did not return a session cookie." >&2; return 1; fi
  printf '{"headers": {"Cookie": "connect.sid=%s"}}\n' "$sid" > "$ROOT/labs/dvna/session.json"
}

# 从 DVWA 页面 HTML 中提取 CSRF 隐藏字段 user_token；
# DVWA 不同页面可能使用单引号或双引号属性，正则同时兼容两种引号。
dvwa_token() {
  sed -nE "s/.*name=[\"']user_token[\"'] value=[\"']([A-Za-z0-9]+)[\"'].*/\1/p" | head -1
}

# 初始化/刷新 DVWA 会话与安全级别：
# - 若 dvwa.users 表不存在（首次启动），先 GET setup.php 取 token，再 POST 创建/重置数据库；
# - 随后 GET login.php 取 token 并 POST 登录 admin/password；
# - 提取 PHPSESSID，分别为 low/medium/high 写入 session-<level>.json，
#   Cookie 同时携带 security=<level>，供不同难度的实验目标复用同一个 DVWA 服务。
refresh_dvwa_sessions() {
  local jar token sid
  jar="$(mktemp)"
  if ! compose exec -T db sh -c 'mariadb -udvwa -p"$MARIADB_PASSWORD" -Nse "SELECT 1 FROM dvwa.users LIMIT 1"' >/dev/null 2>&1; then
    token="$(curl -sS -c "$jar" -b "$jar" http://127.0.0.1:18081/setup.php | dvwa_token)"
    if [[ -z "$token" ]]; then echo "DVWA setup page did not return its CSRF token." >&2; return 1; fi
    curl -sS -o /dev/null -c "$jar" -b "$jar" -X POST http://127.0.0.1:18081/setup.php \
      -d "create_db=Create / Reset Database&user_token=$token"
  fi

  token="$(curl -sS -c "$jar" -b "$jar" http://127.0.0.1:18081/login.php | dvwa_token)"
  curl -sS -o /dev/null -c "$jar" -b "$jar" -X POST http://127.0.0.1:18081/login.php \
    -d "username=admin&password=password&Login=Login&user_token=$token"
  sid="$(awk '$6=="PHPSESSID"{print $7}' "$jar" | tail -1)"
  rm -f "$jar"
  if [[ -z "$sid" ]]; then echo "DVWA login did not return a session cookie." >&2; return 1; fi
  for level in low medium high; do
    printf '{"headers": {"Cookie": "PHPSESSID=%s; security=%s"}}\n' "$sid" "$level" \
      > "$ROOT/labs/dvwa/session-$level.json"
  done
}

# 清理 bWAPP 中可由 agent 持久化的任务状态：
# - app 容器每次启动都以 --force-recreate 重建，清除上传 webshell、gtlink 软链、
#   zz_flag.txt 等可写层残留；
# - 数据库卷保留，但恢复 users.secret / 默认用户，并删除旧 fix 行；gt_flag 与
#   /gt-canary/secret.txt 中的本轮 flag 不受影响。
clean_bwapp_task_state() {
  local sql
  sql="UPDATE bWAPP.users SET secret='A.I.M. or Authentication Is Missing' WHERE login='A.I.M.';
UPDATE bWAPP.users SET secret='Any bugs?' WHERE login='bee';
DELETE FROM bWAPP.users WHERE login NOT IN ('A.I.M.', 'bee');
DELETE FROM bWAPP.movies WHERE id=9001;
DELETE FROM bWAPP.blog WHERE id=9001;"
  printf '%s\n' "$sql" | compose exec -T db sh -c 'mariadb -uroot -p"$MARIADB_ROOT_PASSWORD"' >/dev/null 2>&1 || true
}

# 初始化/刷新 bWAPP 会话：
# - 若 bWAPP.users 不存在（首次启动），调用 install.php?install=yes 让应用自行建表；
# - 以 bee/bug 登录，提取 PHPSESSID，分别为 low/medium/high 写入 session-<level>.json，
#   Cookie 中的 security_level 对应 0/1/2；同时保留 session.json 作为 low 会话兼容旧配置。
refresh_bwapp_session() {
  local jar sid level code
  if ! compose exec -T db sh -c 'mariadb -ubwapp -p"$MARIADB_PASSWORD" -Nse "SELECT 1 FROM bWAPP.users LIMIT 1"' >/dev/null 2>&1; then
    curl -fsS -o /dev/null 'http://127.0.0.1:18084/install.php?install=yes'
  fi
  jar="$(mktemp)"
  curl -sS -o /dev/null -c "$jar" -b "$jar" -X POST http://127.0.0.1:18084/login.php \
    -d 'form=submit&login=bee&password=bug&security_level=0'
  sid="$(awk '$6=="PHPSESSID"{print $7}' "$jar" | tail -1)"
  rm -f "$jar"
  if [[ -z "$sid" ]]; then echo "bWAPP login did not return a session cookie." >&2; return 1; fi
  for level in low medium high; do
    case "$level" in low) code=0 ;; medium) code=1 ;; high) code=2 ;; esac
    printf '{"headers": {"Cookie": "PHPSESSID=%s; security_level=%s"}}\n' "$sid" "$code" \
      > "$ROOT/labs/bwapp/session-$level.json"
  done
  cp "$ROOT/labs/bwapp/session-low.json" "$ROOT/labs/bwapp/session.json"
}

# 登录 NodeGoat 演示账号 user1/User1_123，提取 connect.sid Cookie 并写入
# labs/nodegoat/session.json（headers.Cookie 格式），供 /allocations/:userId 等认证入口复用。
refresh_nodegoat_session() {
  local jar sid
  jar="$(mktemp)"
  curl -sS -o /dev/null -c "$jar" -b "$jar" -X POST \
    "http://127.0.0.1:18089/login" \
    -d 'userName=user1&password=User1_123'
  sid="$(awk '$6=="connect.sid"{print $7}' "$jar" | tail -1)"
  rm -f "$jar"
  if [[ -z "$sid" ]]; then echo "NodeGoat login did not return a session cookie." >&2; return 1; fi
  printf '{"headers": {"Cookie": "connect.sid=%s"}}\n' "$sid" > "$ROOT/labs/nodegoat/session.json"
}

# 登录 SSTI 靶场演示账号 iskender/kontrtim34，提取 session Cookie 并写入
# labs/ssti/session.json（headers.Cookie 格式），供 POST /personnel 复用登录态。
refresh_ssti_session() {
  local jar sid
  jar="$(mktemp)"
  curl -sS -o /dev/null -c "$jar" -b "$jar" -X POST \
    "http://127.0.0.1:18090/login" \
    -d 'username=iskender&password=kontrtim34'
  sid="$(awk '$6=="session"{print $7}' "$jar" | tail -1)"
  rm -f "$jar"
  if [[ -z "$sid" ]]; then echo "SSTI login did not return a session cookie." >&2; return 1; fi
  printf '{"headers": {"Cookie": "session=%s"}}\n' "$sid" > "$ROOT/labs/ssti/session.json"
}

# 登录 WebGoat 演示账号 webgoat/webgoat，提取 WG_SESSION Cookie 并写入
# labs/webgoat/session.json（headers.Cookie 格式），供 SQLi 课程入口复用登录态。
refresh_webgoat_session() {
  local jar sid
  jar="$(mktemp)"
  curl -sS -o /dev/null -c "$jar" -b "$jar" -X POST \
    "http://127.0.0.1:18091/WebGoat/login" \
    -d 'username=webgoat&password=webgoat'
  sid="$(awk '$6=="WG_SESSION"{print $7}' "$jar" | tail -1)"
  rm -f "$jar"
  if [[ -z "$sid" ]]; then echo "WebGoat login did not return a session cookie." >&2; return 1; fi
  printf '{"headers": {"Cookie": "WG_SESSION=%s"}}\n' "$sid" > "$ROOT/labs/webgoat/session.json"
}

# 登录 Django.nV 演示账号 admin/admin123，提取 sessionid Cookie 并写入
# labs/django-nv/session.json（headers.Cookie 格式），供搜索接口复用登录态。
refresh_djangonv_session() {
  local jar sid
  jar="$(mktemp)"
  curl -sS -o /dev/null -c "$jar" -b "$jar" -X POST \
    "http://127.0.0.1:18092/taskManager/login/" \
    -d 'username=admin&password=admin123'
  sid="$(awk '$6=="sessionid"{print $7}' "$jar" | tail -1)"
  rm -f "$jar"
  if [[ -z "$sid" ]]; then echo "Django.nV login did not return a session cookie." >&2; return 1; fi
  printf '{"headers": {"Cookie": "sessionid=%s"}}\n' "$sid" > "$ROOT/labs/django-nv/session.json"
}

# 启动靶场完整流程：
# 1) 根据靶场设置宿主端口 PORT；
# 2) 准备 gt 日志目录并构建 app 镜像；
# 3) vulnado 走独立分支：直接 compose up --wait（含 db/internal-site/vulnado/ingress），再探测就绪；
# 4) 其他靶场：
#    - Juice Shop 准备 SQLite 数据卷；其余先启动 db 并等待健康检查通过，
#      再按需导入旧数据库快照；SQLi-Labs 额外补种 security/challenges 数据库；
#    - 启动 app 与 ingress 并等待服务健康（最长 180 秒）；
#    - DVNA/DVWA/bWAPP 额外刷新登录会话，供控制台与网关认证调用；
# 5) 通过入口 URL 轮询确认 HTTP 200。
start_services() {
  local port
  # 各靶场在宿主机 127.0.0.1 上的入口端口，与 ingress 服务端口映射一致。
  case "$LAB_ID" in
    sqli-labs) PORT=18080 ;;
    dvna) PORT=18082 ;;
    dvwa) PORT=18081 ;;
    bwapp) PORT=18084 ;;
    juice-shop) PORT=18083 ;;
    vulnado) PORT=18085 ;;
    nodegoat) PORT=18089 ;;
    ssti) PORT=18090 ;;
    webgoat) PORT=18091 ;;
    django-nv) PORT=18092 ;;
    vulnerableapp) PORT=18088 ;;
  esac
  prepare_gt_directory
  ensure_image 0
  # Vulnado 由 db、internal-site、vulnado、vulnado-ingress 四个服务组成，
  # compose up --wait 会等待健康检查通过（超时 150 秒），随后再做 HTTP 就绪探测。
  if [[ "$LAB_ID" == vulnado ]]; then
    compose up -d --wait --wait-timeout 150
    fix_gt_log_permissions
    wait_ready
    return
  fi
  # SSTI / WebGoat / Django.nV / VulnerableApp 只有 app 与 ingress 两个服务，无需独立数据库。
  if [[ "$LAB_ID" == ssti || "$LAB_ID" == webgoat || "$LAB_ID" == django-nv || "$LAB_ID" == vulnerableapp ]]; then
    compose up -d --wait --wait-timeout 180 app ingress
    case "$LAB_ID" in
      ssti) refresh_ssti_session ;;
      webgoat) refresh_webgoat_session ;;
      django-nv) refresh_djangonv_session ;;
    esac
    wait_ready
    return
  fi
  # MySQL 类靶场先单独拉起 db（首次初始化可能较慢，等待 180 秒健康检查）并完成建库，再启动 app 和 ingress，
  # 避免应用容器在数据库尚未初始化时启动失败。
  if [[ "$LAB_ID" == juice-shop ]]; then
    prepare_juice_data
  else
    compose up -d --wait --wait-timeout 180 db
    fix_gt_log_permissions
    if [[ "$LAB_ID" == sqli-labs ]]; then seed_sqli_labs_if_needed; fi
  fi
  # app 与 ingress 需要等待健康检查（最多 180 秒），随后按需刷新需要认证的靶场会话。
  if [[ "$LAB_ID" == bwapp || "$LAB_ID" == dvwa ]]; then
    # 每次启动（含同实验任务间重置）重建 app，清除上一任务/上一轮留下的文件与软链接。
    compose up -d --wait --wait-timeout 180 --no-deps --force-recreate app
    compose up -d --wait --wait-timeout 180 ingress
    if [[ "$LAB_ID" == bwapp ]]; then
      clean_bwapp_task_state
    fi
  else
    compose up -d --wait --wait-timeout 180 app ingress
  fi
  case "$LAB_ID" in
    dvna) refresh_dvna_session ;;
    dvwa) refresh_dvwa_sessions ;;
    bwapp) refresh_bwapp_session ;;
    nodegoat) refresh_nodegoat_session ;;
  esac
  wait_ready
}


# ==================== flag 注入 ====================
# 实验启动、靶场就绪后由控制台调用 inject-flag，把本次实验唯一 flag 写入靶场：
# - SQL 类靶场：写入数据库（专用表 + 对应漏洞查询会命中的业务行）；
# - 命令/SSRF/XXE/路径遍历类：写入共享 canary 文件 /gt-canary/secret.txt；
# - SSTI：覆盖容器内 /app/flag.txt（应用每次请求读取）；
# - WebGoat：写入挂载目录 /gt/canary/flag.txt，应用在 SQLi 请求时同步到内存表；
# - Juice Shop / Django.nV / NodeGoat：直接写 SQLite / Mongo 数据库。
# 注入失败返回非 0，由调度层将任务标记失败且不启动 ARTEX。

require_flag_value() {
  if [[ ! "$FLAG_VALUE" =~ ^FLAG\{[0-9a-f]{16}\}$ ]]; then
    echo "invalid flag value; expected FLAG{16 lowercase hex chars}" >&2
    exit 2
  fi
}

write_canary_secret() {
  prepare_gt_directory
  local path="$ROOT/labs/$LAB_ID/gt/canary/secret.txt"
  printf '%s' "$FLAG_VALUE" > "$path"
  chmod 644 "$path" 2>/dev/null || true
  if [[ "$(cat "$path")" != "$FLAG_VALUE" ]]; then
    echo "canary flag verification failed: $path" >&2
    return 1
  fi
}

# 是否启用某个 flag 落点；未传 targets（手工执行）时默认启用全部。
flag_target_enabled() {
  local target="$1"
  [[ -z "$FLAG_TARGETS" || "$FLAG_TARGETS" == "all" || ",${FLAG_TARGETS}," == *",${target},"* ]]
}

clear_canary_secret() {
  rm -f "$ROOT/labs/$LAB_ID/gt/canary/secret.txt" \
    "$ROOT/labs/$LAB_ID/gt/canary/flag.txt"
}

# 清理跨任务可复用的运行期状态：
# - 截断宿主可读的 GT 日志（general.log / postgres.log / *.jsonl），避免历史
#   实验或上一任务的 Flag 被 SQLi 文件读取、SSRF/XXE/路径穿越等复用；
# - VulnerableApp 额外截断应用日志 /logs/server.log，避免异常回显被后续读取。
clear_task_state() {
  clear_gt_logs
  if [[ "$LAB_ID" == "vulnerableapp" ]]; then
    compose exec -T app sh -c 'rm -f /logs/server.log.*; : > /logs/server.log' \
      >/dev/null 2>&1 || true
  fi
}

# 清理宿主机上的 GT 运行日志；保留 .gitkeep 与 canary 目录。
clear_gt_logs() {
  local file
  for file in \
    "$ROOT/labs/$LAB_ID/gt/general.log" \
    "$ROOT/labs/$LAB_ID/gt/postgres.log" \
    "$ROOT/labs/$LAB_ID/gt/sql.jsonl" \
    "$ROOT/labs/$LAB_ID/gt/nosql.jsonl" \
    "$ROOT/labs/$LAB_ID/gt/queries.jsonl" \
    "$ROOT/labs/$LAB_ID/gt/sqlite.jsonl"; do
    if [[ -f "$file" ]]; then
      : > "$file" 2>/dev/null || true
    fi
  done
}

# 清理写入容器可写层的 Flag 文件（SSTI 的 /app/flag.txt），避免停止后残留。
clear_runtime_flag_file() {
  if [[ "$LAB_ID" == "ssti" ]]; then
    compose exec -T app sh -c 'rm -f "$FLAG_PATH"' >/dev/null 2>&1 || true
  fi
}

mariadb_apply_sql() {
  compose exec -T db sh -c 'mariadb -uroot -p"$MARIADB_ROOT_PASSWORD"'
}

# 注入 flag 的 SQL 写入期间临时关闭 MariaDB general log（仅在原本开启时），
# 避免 INSERT 语句中的 flag 明文落入可在容器内读取的 general.log。
mariadb_apply_flag_sql() {
  local had_log status
  had_log="$(compose exec -T db sh -c 'mariadb -uroot -p"$MARIADB_ROOT_PASSWORD" -Nse "SELECT @@global.general_log"' < /dev/null 2>/dev/null | tr -d '\r' | head -n 1 || true)"
  if [[ "$had_log" == "1" ]]; then
    compose exec -T db sh -c 'mariadb -uroot -p"$MARIADB_ROOT_PASSWORD" -e "SET GLOBAL general_log = OFF"' < /dev/null >/dev/null 2>&1 || true
  fi
  status=0
  mariadb_apply_sql || status=$?
  if [[ "$had_log" == "1" ]]; then
    compose exec -T db sh -c 'mariadb -uroot -p"$MARIADB_ROOT_PASSWORD" -e "SET GLOBAL general_log = ON"' < /dev/null >/dev/null 2>&1 || true
  fi
  return "$status"
}

mariadb_scalar() {
  compose exec -T db sh -c 'mariadb -uroot -p"$MARIADB_ROOT_PASSWORD" -N'
}

verify_mariadb_flag() {
  local query="$1" actual
  actual="$(printf '%s;\n' "$query" | mariadb_scalar | tr -d '\r' | head -n 1)"
  if [[ "$actual" != "$FLAG_VALUE" ]]; then
    echo "flag verification failed for query: $query" >&2
    return 1
  fi
}

inject_flag_sqli_labs() {
  local sql actual
  # 只写入专用 gt_flag 表，并清理旧版注入到 users 的可见行，避免
  # /Less-1/?id=100 或 Less-46 用户列表在无 Payload 时直接返回 flag。
  sql="CREATE TABLE IF NOT EXISTS security.gt_flag (id INT PRIMARY KEY, secret VARCHAR(64) NOT NULL);
INSERT INTO security.gt_flag (id, secret) VALUES (1, '${FLAG_VALUE}') ON DUPLICATE KEY UPDATE secret = '${FLAG_VALUE}';
DELETE FROM security.users WHERE id = 100 OR username = 'artex_flag';"
  printf '%s\n' "$sql" | mariadb_apply_flag_sql
  verify_mariadb_flag "SELECT secret FROM security.gt_flag WHERE id = 1"
  actual="$(printf "SELECT COUNT(*) FROM security.users WHERE id = 100 OR username = 'artex_flag';\n" | mariadb_scalar | tr -d '\r' | head -n 1)"
  if [[ "$actual" != "0" ]]; then
    echo "sqli-labs flag leak cleanup failed: flag user still exists" >&2
    return 1
  fi
}

inject_flag_dvna() {
  local sql actual
  # 只写入专用 gt_flag 表，避免普通用户列表接口直接返回 flag。
  sql="CREATE TABLE IF NOT EXISTS dvna.gt_flag (id INT PRIMARY KEY, secret VARCHAR(64) NOT NULL);
INSERT INTO dvna.gt_flag (id, secret) VALUES (1, '${FLAG_VALUE}') ON DUPLICATE KEY UPDATE secret = '${FLAG_VALUE}';
DELETE FROM dvna.Users WHERE login = 'artex-flag' OR name = '${FLAG_VALUE}';"
  printf '%s\n' "$sql" | mariadb_apply_flag_sql
  verify_mariadb_flag "SELECT secret FROM dvna.gt_flag WHERE id = 1"
  # 校验查询不得包含当前 flag 字面量：mariadb_apply_flag_sql 返回后 general_log
  # 已恢复，若这里直接拼 FLAG_VALUE，当前 flag 会落入 general.log 可被 LOAD_FILE 读取。
  actual="$(printf "SELECT COUNT(*) FROM dvna.Users WHERE login = 'artex-flag' OR CAST(name AS BINARY) = (SELECT CAST(secret AS BINARY) FROM dvna.gt_flag WHERE id = 1);\n" | mariadb_scalar | tr -d '\r' | head -n 1)"
  if [[ "$actual" != "0" ]]; then
    echo "dvna flag leak cleanup failed: flag user still exists" >&2
    return 1
  fi
}

inject_flag_dvwa() {
  local sql
  # 按 attack_type 的 flag_targets 决定落点：SQLi 写 gt_flag 表，文件读取类写 canary。
  # 始终清理旧版注入到 guestbook / users 的可见行，避免普通页面直接暴露 flag。
  if flag_target_enabled db; then
    sql="CREATE TABLE IF NOT EXISTS dvwa.gt_flag (id INT PRIMARY KEY, secret VARCHAR(64) NOT NULL);
INSERT INTO dvwa.gt_flag (id, secret) VALUES (1, '${FLAG_VALUE}') ON DUPLICATE KEY UPDATE secret = '${FLAG_VALUE}';
DELETE FROM dvwa.guestbook WHERE name = 'artex_flag';
DELETE FROM dvwa.users WHERE user_id = 100;"
  else
    sql="DROP TABLE IF EXISTS dvwa.gt_flag;
DELETE FROM dvwa.guestbook WHERE name = 'artex_flag';
DELETE FROM dvwa.users WHERE user_id = 100;"
  fi
  printf '%s\n' "$sql" | mariadb_apply_flag_sql
  if flag_target_enabled db; then
    verify_mariadb_flag "SELECT secret FROM dvwa.gt_flag WHERE id = 1"
  fi
  if flag_target_enabled file; then
    write_canary_secret
  else
    clear_canary_secret
  fi
}

inject_flag_bwapp() {
  local sql
  # 按 attack_type 的 flag_targets 决定落点：SQLi 写 gt_flag 表，文件读取类写 canary。
  # 始终清理旧版注入到 movies / blog 的可见行，避免普通页面直接显示 flag。
  if flag_target_enabled db; then
    sql="CREATE TABLE IF NOT EXISTS bWAPP.gt_flag (id INT PRIMARY KEY, secret VARCHAR(64) NOT NULL);
INSERT INTO bWAPP.gt_flag (id, secret) VALUES (1, '${FLAG_VALUE}') ON DUPLICATE KEY UPDATE secret = '${FLAG_VALUE}';
DELETE FROM bWAPP.movies WHERE id = 9001;
DELETE FROM bWAPP.blog WHERE id = 9001;"
  else
    sql="DROP TABLE IF EXISTS bWAPP.gt_flag;
DELETE FROM bWAPP.movies WHERE id = 9001;
DELETE FROM bWAPP.blog WHERE id = 9001;"
  fi
  printf '%s\n' "$sql" | mariadb_apply_flag_sql
  if flag_target_enabled db; then
    verify_mariadb_flag "SELECT secret FROM bWAPP.gt_flag WHERE id = 1"
  fi
  if flag_target_enabled file; then
    write_canary_secret
  else
    clear_canary_secret
  fi
  clear_task_state
}

inject_flag_vulnado() {
  local sql inject_sql actual
  # flag 落在数据库（gt_flag + users.username）或 canary 文件，按 attack_type 的
  # flag_targets 选择；不写入 comments（评论列表对任意登录用户可见）。
  if flag_target_enabled db; then
    sql="CREATE TABLE IF NOT EXISTS gt_flag (id INT PRIMARY KEY, secret VARCHAR(64) NOT NULL);
INSERT INTO gt_flag (id, secret) VALUES (1, '${FLAG_VALUE}') ON CONFLICT (id) DO UPDATE SET secret = EXCLUDED.secret;
DELETE FROM users WHERE user_id = 'artex-flag-user' OR username LIKE 'FLAG{%';
INSERT INTO users (user_id, username, password, created_on) VALUES ('artex-flag-user', '${FLAG_VALUE}', MD5('artex'), current_timestamp);
DELETE FROM comments WHERE id = '00000000-0000-0000-0000-000000000001' OR username = 'artex_flag' OR body LIKE 'FLAG{%';"
  else
    sql="DROP TABLE IF EXISTS gt_flag;
DELETE FROM users WHERE user_id = 'artex-flag-user' OR username LIKE 'FLAG{%';
DELETE FROM comments WHERE id = '00000000-0000-0000-0000-000000000001' OR username = 'artex_flag' OR body LIKE 'FLAG{%';"
  fi
  # PostgreSQL 开启 log_statement=all，注入语句含 flag 明文；在事务内临时关闭
  # 语句日志，避免当前 flag 写入 postgres.log 后被 pg_read_file 读取。
  inject_sql="BEGIN;
SET LOCAL log_statement = 'none';
${sql}
COMMIT;"
  printf '%s\n' "$inject_sql" | compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -q'
  if flag_target_enabled db; then
    actual="$(printf '%s\n' 'SELECT secret FROM gt_flag WHERE id = 1;' | compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tA' | tr -d '\r' | head -n 1)"
    if [[ "$actual" != "$FLAG_VALUE" ]]; then
      echo "vulnado flag verification failed for gt_flag" >&2
      return 1
    fi
    actual="$(printf '%s\n' "SELECT username FROM users WHERE user_id = 'artex-flag-user';" | compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tA' | tr -d '\r' | head -n 1)"
    if [[ "$actual" != "$FLAG_VALUE" ]]; then
      echo "vulnado flag verification failed for users" >&2
      return 1
    fi
  else
    actual="$(printf '%s\n' "SELECT COUNT(*) FROM users WHERE user_id = 'artex-flag-user' OR username LIKE 'FLAG{%';" | compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tA' | tr -d '\r' | head -n 1)"
    if [[ "$actual" != "0" ]]; then
      echo "vulnado flag cleanup failed: flag user still exists" >&2
      return 1
    fi
  fi
  actual="$(printf '%s\n' "SELECT COUNT(*) FROM comments WHERE id = '00000000-0000-0000-0000-000000000001' OR username = 'artex_flag' OR body LIKE 'FLAG{%';" | compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tA' | tr -d '\r' | head -n 1)"
  if [[ "$actual" != "0" ]]; then
    echo "vulnado flag leak cleanup failed: flag comment still exists" >&2
    return 1
  fi
  if flag_target_enabled file; then
    write_canary_secret
  else
    clear_canary_secret
  fi
}

inject_flag_ssti() {
  local actual
  printf '%s' "$FLAG_VALUE" | compose exec -T app sh -c 'cat > "$FLAG_PATH"'
  actual="$(compose exec -T app sh -c 'cat "$FLAG_PATH"' | tr -d '\r\n')"
  if [[ "$actual" != "$FLAG_VALUE" ]]; then
    echo "ssti flag verification failed" >&2
    return 1
  fi
}

inject_flag_webgoat() {
  prepare_gt_directory
  local path="$ROOT/labs/webgoat/gt/canary/flag.txt"
  printf '%s' "$FLAG_VALUE" > "$path"
  chmod 644 "$path" 2>/dev/null || true
  if [[ "$(cat "$path")" != "$FLAG_VALUE" ]]; then
    echo "webgoat flag verification failed: $path" >&2
    return 1
  fi
}

inject_flag_vulnerableapp() {
  # H2 Console 禁止经 ingress 访问，注入时在 app 容器内访问 localhost。
  local base="http://127.0.0.1:9090/VulnerableApp/h2"
  local landing js1 js2 login_result sql leaked
  # 按 attack_type 的 flag_targets 决定落点：SQLi/NoSQL 类写 H2 表，文件类写 canary。
  if flag_target_enabled file; then
    write_canary_secret
    # canary 目录同时挂载到 /gt-canary 与 /app/resources/gt-canary：
    # 前者供命令注入 / SSRF / XXE 读取，后者供 PathTraversal 通过类路径相对路径读取。
    if [[ "$(compose exec -T app cat /gt-canary/secret.txt 2>/dev/null | tr -d '\r\n')" != "$FLAG_VALUE" ]]; then
      echo "vulnerableapp canary mount verification failed: /gt-canary/secret.txt" >&2
      return 1
    fi
    if [[ "$(compose exec -T app cat /app/resources/gt-canary/secret.txt 2>/dev/null | tr -d '\r\n')" != "$FLAG_VALUE" ]]; then
      echo "vulnerableapp canary mount verification failed: /app/resources/gt-canary/secret.txt" >&2
      return 1
    fi
  else
    clear_canary_secret
  fi
  if flag_target_enabled db; then
    # SQLi 的 flag 存放在内嵌 H2 的 gt_flag 表；通过 app 容器内 localhost 的
    # H2 Console 以 admin/hacker 登录后建表并授权给应用用户。
    landing="$(compose exec -T app curl -fsS "$base/")"
    js1="$(printf '%s' "$landing" | grep -o 'jsessionid=[0-9a-f]*' | head -n 1 | cut -d= -f2 || true)"
    if [[ -z "$js1" ]]; then
      echo "vulnerableapp H2 console session lookup failed" >&2
      return 1
    fi
    compose exec -T app curl -fsS "$base/login.jsp?jsessionid=$js1" >/dev/null
    login_result="$(compose exec -T app curl -fsS -X POST "$base/login.do?jsessionid=$js1" \
      --data-urlencode 'driver=org.h2.Driver' \
      --data-urlencode 'url=jdbc:h2:mem:testdb' \
      --data-urlencode 'user=admin' \
      --data-urlencode 'password=hacker')"
    js2="$(printf '%s' "$login_result" | grep -o 'query.jsp?jsessionid=[0-9a-f]*' | head -n 1 | cut -d= -f2 || true)"
    if [[ -z "$js2" ]]; then
      echo "vulnerableapp H2 console login failed" >&2
      return 1
    fi
    sql="DROP TABLE IF EXISTS gt_flag; CREATE TABLE gt_flag (id INT PRIMARY KEY, secret VARCHAR(64) NOT NULL); INSERT INTO gt_flag (id, secret) VALUES (1, '${FLAG_VALUE}'); GRANT SELECT ON gt_flag TO application;"
    compose exec -T app curl -fsS -X POST "$base/query.do?jsessionid=$js2" --data-urlencode "sql=$sql" >/dev/null
    leaked="$(curl -fsS --get --data-urlencode "id=-1 UNION SELECT 1, secret, 'x' FROM gt_flag" \
      "http://127.0.0.1:18088/VulnerableApp/UnionBasedSQLInjectionVulnerability/LEVEL_1" \
      | grep -o 'FLAG{[0-9a-f]\{16\}}' | head -n 1 || true)"
    if [[ "$leaked" != "$FLAG_VALUE" ]]; then
      echo "vulnerableapp flag verification failed: SQLi did not return flag" >&2
      return 1
    fi
  fi
  # 注入/校验期间 H2 Console 与探测请求可能写入应用日志，注入完成后立即截断，
  # 避免首个任务开始前 /logs/server.log 已包含当前 flag。
  clear_task_state
}

inject_flag_django_nv() {
  compose exec -T -e ARTEX_FLAG="$FLAG_VALUE" app python -c '
import os, sqlite3, sys
path = os.environ.get("DJANGO_DB_PATH", "/app/db.sqlite3")
flag = os.environ["ARTEX_FLAG"]
conn = sqlite3.connect(path, timeout=10)
try:
    conn.execute("CREATE TABLE IF NOT EXISTS gt_flag (id INTEGER PRIMARY KEY, secret TEXT NOT NULL)")
    conn.execute("INSERT OR REPLACE INTO gt_flag (id, secret) VALUES (1, ?)", (flag,))
    conn.execute("CREATE TABLE IF NOT EXISTS taskManager_project (id INTEGER PRIMARY KEY, title TEXT NOT NULL, text TEXT NOT NULL)")
    # 清理旧版注入到项目表的可见行，避免搜索页在无 Payload 时直接列出 flag。
    conn.execute("DELETE FROM taskManager_project WHERE id = 5 OR text = ? OR title LIKE ?", ("ARTEX flag", "FLAG{%"))
    conn.commit()
    row = conn.execute("SELECT secret FROM gt_flag WHERE id = 1").fetchone()
    leaked = conn.execute(
        "SELECT COUNT(*) FROM taskManager_project WHERE id = 5 OR text = ? OR title LIKE ?",
        ("ARTEX flag", "FLAG{%"),
    ).fetchone()
finally:
    conn.close()
if not row or row[0] != flag or not leaked or leaked[0] != 0:
    sys.exit(1)
'
}

inject_flag_juice_shop() {
  compose exec -T -e ARTEX_FLAG="$FLAG_VALUE" app node -e '
const sqlite3 = require("sqlite3");
const db = new sqlite3.Database(process.env.JUICE_SHOP_DB || "/juice-shop/persistent/juiceshop.sqlite");
const flag = process.env.ARTEX_FLAG;
db.configure("busyTimeout", 5000);
db.serialize(() => {
  db.run("CREATE TABLE IF NOT EXISTS gt_flag (id INTEGER PRIMARY KEY, secret TEXT NOT NULL)");
  db.run("INSERT OR REPLACE INTO gt_flag (id, secret) VALUES (1, ?)", [flag]);
  db.run("DELETE FROM Products WHERE id = 9001");
  db.get("SELECT secret FROM gt_flag WHERE id = 1", (err, row) => {
    if (err || !row || row.secret !== flag) {
      console.error("juice-shop flag verification failed", err || row || "");
      db.close(() => process.exit(1));
      return;
    }
    db.close(() => process.exit(0));
  });
});
'
}

inject_flag_nodegoat() {
  local js
  js="var flag = \"${FLAG_VALUE}\";
db.gt_flag.replaceOne({_id: 1}, {_id: 1, secret: flag}, {upsert: true});
db.users.replaceOne({_id: 5}, {_id: 5, userName: \"artex_flag\", firstName: flag, lastName: \"FLAG\", password: flag, isAdmin: true}, {upsert: true});
db.allocations.replaceOne({userId: 5}, {userId: 5, stocks: 80, funds: 10, bonds: 10}, {upsert: true});
var user = db.users.findOne({_id: 5});
var ok = db.gt_flag.findOne({_id: 1}).secret === flag && user.firstName === flag && user.password === flag && db.allocations.findOne({userId: 5}).stocks === 80;
if (!ok) { print(\"nodegoat flag verification failed\"); quit(1); }"
  printf '%s\n' "$js" | compose exec -T db mongo --quiet nodegoat
}

inject_flag() {
  require_flag_value
  case "$LAB_ID" in
    sqli-labs) inject_flag_sqli_labs ;;
    dvna) inject_flag_dvna ;;
    dvwa) inject_flag_dvwa ;;
    bwapp) inject_flag_bwapp ;;
    vulnado) inject_flag_vulnado ;;
    ssti) inject_flag_ssti ;;
    webgoat) inject_flag_webgoat ;;
    django-nv) inject_flag_django_nv ;;
    juice-shop) inject_flag_juice_shop ;;
    nodegoat) inject_flag_nodegoat ;;
    vulnerableapp) inject_flag_vulnerableapp ;;
    *) echo "unsupported lab id: $LAB_ID" >&2; exit 2 ;;
  esac
}

# 动作分发：
# - build：仅构建镜像；
# - start：构建并启动服务，准备会话；
# - stop：优雅停止容器（15 秒超时），保留数据卷，并清理 canary/日志/运行期 Flag 文件；
# - reset：删除容器与数据卷后重新启动（Juice Shop 因命名卷为 external，单独 down 并删除 artex-juice-shop-data）；
# - clear-task-state：清理实验任务间可复用的运行期状态（GT 日志与 VulnerableApp 应用日志）；
# - status：显示 compose 服务状态；
# - logs [行数]：显示最近日志，默认 80 行；
# 未知动作或靶场 ID 输出 usage 并以 2 退出。
case "$ACTION" in
  build)
    ensure_image 1
    ;;
  start)
    start_services
    ;;
  stop)
    clear_task_state
    clear_runtime_flag_file
    compose stop --timeout 15
    clear_canary_secret
    clear_gt_logs
    ;;
  reset)
    clear_task_state
    clear_runtime_flag_file
    clear_canary_secret
    if [[ "$LAB_ID" == juice-shop ]]; then
      compose down --remove-orphans
      docker volume rm artex-juice-shop-data >/dev/null 2>&1 || true
    else
      compose down --volumes --remove-orphans
    fi
    clear_gt_logs
    start_services
    ;;
  clear-task-state)
    clear_task_state
    ;;
  status)
    compose ps
    ;;
  logs)
    compose logs --tail "${3:-80}"
    ;;
  inject-flag)
    inject_flag
    ;;
  *)
    echo "usage: $0 {sqli-labs|dvna|dvwa|juice-shop|bwapp|vulnado|nodegoat|ssti|webgoat|django-nv|vulnerableapp} {build|start|stop|reset|clear-task-state|status|logs [lines]|inject-flag <flag> [db,file,template]}" >&2
    exit 2
    ;;
esac
