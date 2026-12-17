# 网关命令行入口：支持通过 ``python -m gateway`` 直接启动检测网关服务。
# 实际服务实现位于 gateway.proxy:app（FastAPI 应用），本模块只负责加载配置并交给 uvicorn 运行。
from __future__ import annotations

import uvicorn

from gateway.config import GatewayConfig


def main() -> None:
    # 从本地设置文件 .local/detector.json 与环境变量加载配置。
    # 注意：此处尽管读取了 config 变量，实际下游代理在 startup 事件中
    # 会再次调用 GatewayConfig.from_env() 构建自己的配置实例。
    config = GatewayConfig.from_env()
    # 使用 uvicorn 运行 FastAPI 应用字符串，便于支持重载/多工作进程场景。
    # host 固定为 0.0.0.0 以便靶场容器/外部客户端访问，端口固定为 8080。
    uvicorn.run(
        "gateway.proxy:app",
        host="0.0.0.0",
        port=8080,
        log_level="info",
    )


# 仅在直接执行该模块时启动服务；被导入时不会产生副作用。
if __name__ == "__main__":
    main()
