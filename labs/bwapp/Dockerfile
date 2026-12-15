ARG PHP_BASE=php:8.3-apache-bookworm@sha256:353569a793b80b5e7e90bd750f5939e21b9f2a96b22cf77d6fa86cb0fc23570f
FROM ${PHP_BASE}

ARG HTTP_PROXY
ARG HTTPS_PROXY
ARG NO_PROXY
ENV http_proxy=${HTTP_PROXY} \
    https_proxy=${HTTPS_PROXY} \
    no_proxy=${NO_PROXY} \
    DEBIAN_FRONTEND=noninteractive

RUN find /etc/apt -type f -exec sed -i 's|http://deb.debian.org|https://deb.debian.org|g' {} + \
    && apt-get -o Acquire::Retries=5 update \
    && apt-get install -y --no-install-recommends \
       curl libcurl4-openssl-dev libfreetype6-dev libjpeg62-turbo-dev \
       libonig-dev libpng-dev libzip-dev \
    && docker-php-ext-configure gd --with-freetype --with-jpeg \
    && docker-php-ext-install -j"$(nproc)" curl gd mbstring mysqli pdo_mysql zip \
    && a2enmod rewrite headers \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /var/www/html
COPY app/ /var/www/html/
EXPOSE 80
CMD ["apache2-foreground"]
