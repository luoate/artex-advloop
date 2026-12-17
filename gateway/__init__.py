# ARTEX 检测网关（gateway）包入口。
# 本包位于实验靶场与攻击回放/评估客户端之间，负责：
#   1. 接收所有发往靶场的 HTTP 请求（见 gateway.proxy）；
#   2. 将请求归一化为统一的候选文本（见 gateway.normalize / gateway.textnorm）；
#   3. 调用规则检测器或模型检测器给出 SQL 注入判定（见 gateway.detector）；
#   4. 依据运行模式（observe/block）决定放行或拦截，并记录请求与响应证据。
# 此文件本身不导出任何符号，仅用于将 gateway 标记为常规 Python 包。