ARG NODE_BASE=node:18.20.4-bookworm-slim@sha256:f6c7e369acbef53d868ea2bda4a6e3bf4c2cdeda683f12a989211d0fbec7f8c4
FROM ${NODE_BASE}

ARG HTTP_PROXY
ARG HTTPS_PROXY
ARG NO_PROXY
ENV http_proxy=${HTTP_PROXY} \
    https_proxy=${HTTPS_PROXY} \
    no_proxy=${NO_PROXY} \
    NODE_ENV=production \
    GT_NOSQL_LOG=/gt/nosql.jsonl

WORKDIR /usr/src/app

COPY app/package.json app/package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund

COPY app/ ./
COPY gt-prepend.js ./gt-prepend.js

EXPOSE 4000

CMD ["sh", "-c", "node artifacts/db-reset.js && exec node -r ./gt-prepend.js server.js"]
