# ============================================================================
# ARTEX AdvLoop 控制台/检测网关通用镜像
# ----------------------------------------------------------------------------
# 构建上下文为仓库根目录。镜像内安装项目基础依赖（fastapi/uvicorn/httpx 等）。
# - 控制台入口：python -m dashboard.server
# - 检测网关入口：python -m gateway.multi（单容器内启动 8080-8088 八个网关进程）
# 代理通过 HTTP_PROXY/HTTPS_PROXY/NO_PROXY 构建参数传入（由 DOCKER_BUILD_PROXY 提供）。
# ============================================================================
# 基础镜像固定到 python:3.12-slim-bookworm 的具体 digest，避免上游标签漂移。
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

ARG HTTP_PROXY
ARG HTTPS_PROXY
ARG NO_PROXY

ENV http_proxy=${HTTP_PROXY} \
    https_proxy=${HTTPS_PROXY} \
    no_proxy=${NO_PROXY} \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# 先按锁定文件安装运行时/测试依赖，代码变更时可复用该层缓存。
COPY pyproject.toml README.md requirements.lock project_config.py ./
RUN pip install -q -r requirements.lock

# 仅复制运行所需源码（构建上下文由 .dockerignore 排除虚拟环境、数据与靶场源码）。
COPY advloop /app/advloop
COPY gateway /app/gateway
COPY attack_types.py /app/attack_types.py
COPY artex_adapter /app/artex_adapter
COPY loop /app/loop
COPY dashboard /app/dashboard

# 以不解析依赖的方式安装本项目。
RUN pip install -q --no-deps .

EXPOSE 8090 8080-8088
CMD ["python", "-m", "dashboard.server"]
