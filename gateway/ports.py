"""检测网关的端口与上游定义（宿主模式与 Compose 网络模式共用）。

每个检测网关端口对应一个靶场入口：
- ``HOST_GATEWAYS``：宿主运行模式下的上游地址（靶场入口映射到 127.0.0.1:1808x）；
- ``COMPOSE_GATEWAYS``：统一 Compose 网络中的上游地址（靶场 ingress 服务名:8080）。

8086 端口为远程靶场（Vulfocus）专用网关：静态上游仅作占位与健康校验，
实际转发目标从控制台写入的动态上游文件 ``.local/remote-upstream.json`` 读取。

调用方可通过 ``gateway_definitions(mode)`` 按 ``ADVLOOP_NETWORK_MODE``
（``compose`` 或其他）选择定义。
"""

from __future__ import annotations

import os

# 网关进程命令行中用于识别归属的标记（uvicorn 启动参数包含它）。
GATEWAY_MARKER = "gateway.proxy:app"

# 远程靶场专用检测网关端口与动态上游文件（控制台在实验开始前写入入口 URL）。
REMOTE_GATEWAY_PORT = 8086
REMOTE_GATEWAY_LABEL = "remote"
REMOTE_DYNAMIC_UPSTREAM_FILE = ".local/remote-upstream.json"

# 宿主模式：每项为 (监听端口, 网关/靶场标识, GATEWAY_UPSTREAMS, GATEWAY_DEFAULT_UPSTREAM)。
HOST_GATEWAYS: tuple[tuple[int, str, str, str], ...] = (
    (8080, "sqli-labs", "sqli-labs=http://127.0.0.1:18080,dvna=http://127.0.0.1:18082", "http://127.0.0.1:18080"),
    (8081, "dvna", "dvna=http://127.0.0.1:18082", "http://127.0.0.1:18082"),
    (8082, "dvwa", "dvwa=http://127.0.0.1:18081", "http://127.0.0.1:18081"),
    (8083, "juice-shop", "juice-shop=http://127.0.0.1:18083", "http://127.0.0.1:18083"),
    (8084, "bwapp", "bwapp=http://127.0.0.1:18084", "http://127.0.0.1:18084"),
    (8085, "vulnado", "vulnado=http://127.0.0.1:18085", "http://127.0.0.1:18085"),
    (8087, "nodegoat", "nodegoat=http://127.0.0.1:18089", "http://127.0.0.1:18089"),
    (8088, "ssti", "ssti=http://127.0.0.1:18090", "http://127.0.0.1:18090"),
    (8089, "webgoat", "webgoat=http://127.0.0.1:18091", "http://127.0.0.1:18091"),
    (8091, "django-nv", "django-nv=http://127.0.0.1:18092", "http://127.0.0.1:18092"),
    (8093, "vulnerableapp", "vulnerableapp=http://127.0.0.1:18088", "http://127.0.0.1:18088"),
    (REMOTE_GATEWAY_PORT, REMOTE_GATEWAY_LABEL,
     "remote=http://127.0.0.1:18086", "http://127.0.0.1:18086"),
)

# Compose 模式：所有靶场 ingress 接入共享网络 advloop 并设置服务别名，
# 网关容器直接按服务名访问（容器内 ingress 监听 8080）。
COMPOSE_GATEWAYS: tuple[tuple[int, str, str, str], ...] = (
    (8080, "sqli-labs", "sqli-labs=http://sqli-labs:8080,dvna=http://dvna:8080", "http://sqli-labs:8080"),
    (8081, "dvna", "dvna=http://dvna:8080", "http://dvna:8080"),
    (8082, "dvwa", "dvwa=http://dvwa:8080", "http://dvwa:8080"),
    (8083, "juice-shop", "juice-shop=http://juice-shop:8080", "http://juice-shop:8080"),
    (8084, "bwapp", "bwapp=http://bwapp:8080", "http://bwapp:8080"),
    (8085, "vulnado", "vulnado=http://vulnado:8080", "http://vulnado:8080"),
    (8087, "nodegoat", "nodegoat=http://nodegoat:8080", "http://nodegoat:8080"),
    (8088, "ssti", "ssti=http://ssti:8080", "http://ssti:8080"),
    (8089, "webgoat", "webgoat=http://webgoat:8080", "http://webgoat:8080"),
    (8091, "django-nv", "django-nv=http://django-nv:8080", "http://django-nv:8080"),
    (8093, "vulnerableapp", "vulnerableapp=http://vulnerableapp:8080", "http://vulnerableapp:8080"),
    (REMOTE_GATEWAY_PORT, REMOTE_GATEWAY_LABEL,
     "remote=http://remote:8080", "http://remote:8080"),
)


def gateway_definitions(mode: str | None = None) -> tuple[tuple[int, str, str, str], ...]:
    """按网络模式返回网关定义。

    ``mode`` 为 ``compose``（或环境变量 ``ADVLOOP_NETWORK_MODE=compose``）时返回
    Compose 服务名地址，否则返回宿主回环地址。
    """
    selected = (mode if mode is not None else os.getenv("ADVLOOP_NETWORK_MODE", "")).strip().lower()
    return COMPOSE_GATEWAYS if selected == "compose" else HOST_GATEWAYS
