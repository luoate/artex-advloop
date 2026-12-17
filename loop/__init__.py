# loop 包：ARTEX 对抗式 SQL 注入闭环实验工具包。
#
# 本包负责把「攻击生成（ARTEX）→ 网关检测 → 回放/采集 → 真值判定 → 样本归档 → 指标评估」
# 串成可重复的闭环，并提供离线基线（文本 CSV 与 HTTP 请求用例）、payload 确定性变异、
# 不可变数据集版本注册表以及可从前端启停的 campaign 自动化编排。
# 各子模块职责：
#   - campaign   : YAML campaign 配置的数据类与加载逻辑
#   - orchestrator: 采集/回放/基线/真值/指标流水线与实时 campaign 辅助函数
#   - automation : 实时与模拟 campaign 的状态机、ARTEX 任务编排与单线程管理器
#   - archive    : 离线评估档案的校验、冻结发布、读取与指标报告
#   - registry   : 基于 SQLite 的版本化数据集、切分归属与检测器运行记录
#   - evaluate   : 二分类指标、按家族召回率与逃逸率统计
#   - mutations  : SQLi payload 的确定性变异算子
#   - text_baseline / request_baseline : 用规则检测器生成离线基线评估档案
#   - cli        : Typer 命令行入口
