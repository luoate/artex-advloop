#!/bin/bash
# ============================================================================
# MariaDB 容器首次初始化时授予靶场用户全局权限
# ----------------------------------------------------------------------------
# 执行环境：
#   由各靶场 compose.yaml 以只读方式挂载到 db 容器的
#   /docker-entrypoint-initdb.d/20-grant-lab-user.sh。MariaDB 官方镜像在首次初始化
#   新数据卷时会按文件名顺序执行该目录下的脚本（此处排在内置初始化之后）。
#
# 作用：
#   MariaDB 镜像已通过 MARIADB_USER / MARIADB_PASSWORD 创建了仅拥有 MARIADB_DATABASE
#   权限的普通用户；但 DVWA 的 setup.php、bWAPP 的安装页面等需要建库/删库/建表等更高权限，
#   因此这里给 MARIADB_USER 授予 *.* 全局权限（WITH GRANT OPTION），供靶场初始化与实验使用。
#
# 依赖/环境变量：
#   MARIADB_ROOT_PASSWORD（root 密码）、MARIADB_USER（要授权的账号名），由 Compose 注入。
#   仅在数据卷为空、首次启动时执行一次；已有数据卷不会重跑。
# 副作用：修改数据库用户权限并 FLUSH PRIVILEGES；失败时因 set -e 使容器初始化失败。
# ============================================================================
set -e

# 通过 heredoc 将授权 SQL 交给 mariadb 客户端；密码从环境变量读取并加引号防止空格/特殊字符问题。
mariadb -uroot -p"${MARIADB_ROOT_PASSWORD}" <<SQL
GRANT ALL PRIVILEGES ON *.* TO '${MARIADB_USER}'@'%' WITH GRANT OPTION;
FLUSH PRIVILEGES;
SQL
