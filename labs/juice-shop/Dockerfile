ARG NODE_BASE=node:18.20.4-bookworm-slim@sha256:f6c7e369acbef53d868ea2bda4a6e3bf4c2cdeda683f12a989211d0fbec7f8c4
FROM ${NODE_BASE}

LABEL org.opencontainers.image.base.digest="sha256:f6c7e369acbef53d868ea2bda4a6e3bf4c2cdeda683f12a989211d0fbec7f8c4"

ARG JUICE_SHOP_VERSION=17.3.0
WORKDIR /juice-shop
COPY docker/juice-shop-17.3.0_node18_linux_x64.tgz /tmp/juice-shop.tgz
RUN tar xzf /tmp/juice-shop.tgz -C /juice-shop --strip-components=1 \
    && rm /tmp/juice-shop.tgz

COPY app/build/server.js /juice-shop/build/server.js
COPY app/build/models/index.js /juice-shop/build/models/index.js
COPY app/models/index.ts /juice-shop/models/index.ts
COPY app/server.ts /juice-shop/server.ts
COPY gt-prepend.js /juice-shop/gt-prepend.js
COPY docker/entrypoint.sh /usr/local/bin/juice-shop-entrypoint
RUN mkdir -p /juice-shop/persistent /juice-shop/gt /juice-shop/logs \
    && chown -R node:node /juice-shop/data /juice-shop/frontend/dist/frontend /juice-shop/i18n /juice-shop/persistent /juice-shop/gt /juice-shop/logs /juice-shop/uploads /juice-shop/ftp /juice-shop/encryptionkeys \
    && chmod 755 /usr/local/bin/juice-shop-entrypoint

USER node
WORKDIR /juice-shop
ENV NODE_ENV=production PORT=3000 GT_SQL_LOG=/juice-shop/gt/queries.jsonl
EXPOSE 3000
ENTRYPOINT ["/usr/local/bin/juice-shop-entrypoint"]
