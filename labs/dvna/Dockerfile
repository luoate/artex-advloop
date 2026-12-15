ARG NODE_BASE=node:18.20.4-bookworm-slim@sha256:f6c7e369acbef53d868ea2bda4a6e3bf4c2cdeda683f12a989211d0fbec7f8c4
FROM ${NODE_BASE}

ARG HTTP_PROXY
ARG HTTPS_PROXY
WORKDIR /app

COPY app/package.json ./package.json
RUN npm_config_registry=https://registry.npmmirror.com \
    npm_config_proxy="$HTTP_PROXY" npm_config_https_proxy="$HTTPS_PROXY" \
    npm install --omit=dev --legacy-peer-deps --ignore-scripts --no-audit --no-fund \
    && npm_config_registry=https://registry.npmmirror.com \
       npm_config_proxy="$HTTP_PROXY" npm_config_https_proxy="$HTTPS_PROXY" \
       npm install --omit=dev --no-save --legacy-peer-deps --ignore-scripts \
       --no-audit --no-fund bcryptjs@2.4.3

COPY --chown=node:node app/ /app/
COPY --chown=node:node gt-prepend.js gt-shims.js gt-seed.js /app/
COPY --chown=node:node docker-entrypoint.js /app/docker-entrypoint.js
RUN node /app/gt-shims.js && chown -R node:node /app

USER node
WORKDIR /app
ENV NODE_ENV=production APP_PORT=9090 APP_LISTEN=0.0.0.0
EXPOSE 9090
ENTRYPOINT ["node", "/app/docker-entrypoint.js"]
