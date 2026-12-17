# ============================================================================
# PHP 类靶场通用镜像（sqli-labs / dvwa / dvna / bwapp 等共用，由各 compose.yaml 引用）
# ----------------------------------------------------------------------------
# 基础镜像：php:8.3-apache-bookworm，固定到具体 sha256 digest，避免上游标签漂移。
# 功能：安装并启用 PHP 扩展与 Apache 模块，然后把各靶场构建上下文的 app/ 目录复制到
#       /var/www/html 后以 Apache 前台进程运行（监听 80 端口，由 ingress 反向代理）。
# 构建参数：HTTP_PROXY/HTTPS_PROXY/NO_PROXY 用于在有宿主代理时（如 7897）让 apt 走代理。
# ============================================================================
# 基础镜像地址可通过构建参数 PHP_BASE 覆盖，默认使用固定 digest 的 PHP 8.3 Apache Bookworm 镜像。
ARG PHP_BASE=php:8.3-apache-bookworm@sha256:353569a793b80b5e7e90bd750f5939e21b9f2a96b22cf77d6fa86cb0fc23570f
FROM ${PHP_BASE}

# 接收构建代理参数，避免 BuildKit 构建时 apt 无法访问 Debian 源；
# 同时设置 DEBIAN_FRONTEND=noninteractive，防止 apt-get install 弹出交互式配置界面导致构建卡住。
ARG HTTP_PROXY
ARG HTTPS_PROXY
ARG NO_PROXY
ENV http_proxy=${HTTP_PROXY} \
    https_proxy=${HTTPS_PROXY} \
    no_proxy=${NO_PROXY} \
    DEBIAN_FRONTEND=noninteractive

# 安装 PHP 扩展与系统依赖：
# - 将 /etc/apt 源中的 http://deb.debian.org 替换为 https://，兼容只允许 HTTPS 的代理/网络；
# - apt-get update 重试 5 次；安装 curl 及 gd/mbstring/mysqli/pdo_mysql/zip 编译所需依赖；
# - 用 docker-php-ext-configure/install 编译启用 curl、gd（freetype+jpeg）、mbstring、mysqli、pdo_mysql、zip；
# - a2enmod 启用 Apache rewrite（伪静态/路由）与 headers 模块；
# - 清理 apt 列表减小镜像体积。
RUN find /etc/apt -type f -exec sed -i 's|http://deb.debian.org|https://deb.debian.org|g' {} + \
    && apt-get -o Acquire::Retries=5 update \
    && apt-get install -y --no-install-recommends \
       curl libcurl4-openssl-dev libfreetype6-dev libjpeg62-turbo-dev \
       libonig-dev libpng-dev libzip-dev \
    && docker-php-ext-configure gd --with-freetype --with-jpeg \
    && docker-php-ext-install -j"$(nproc)" curl gd mbstring mysqli pdo_mysql zip \
    && a2enmod rewrite headers \
    && rm -rf /var/lib/apt/lists/*

# 设置站点根目录并将构建上下文中的 app/ 源码复制进去；声明 80 端口并以 Apache 前台模式启动。
WORKDIR /var/www/html
COPY app/ /var/www/html/
EXPOSE 80
CMD ["apache2-foreground"]
