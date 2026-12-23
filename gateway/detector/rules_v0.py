# 内置规则检测器（rules v0）：基于一组带权重的正则规则识别 SQL 注入载荷。
# 在系统中的位置：当 gateway 配置 detector="rules"（或模型配置不可用降级）时，
# proxy.py 调用 RulesDetector.detect() 对归一化请求的所有候选项评分。
# 检测思路：
#   1. 对每个候选文本分别匹配规则；
#   2. 规则命中记录对应权重与证据片段；
#   3. 总分 = 最高命中权重 + 0.05 * (其余命中数)，上限 1.0；
#   4. 分数 >= 阈值（默认 0.5）判为 sqli，否则 benign。
from __future__ import annotations

import re
import time

from gateway.detector.base import Candidate, DetectionResult, NormalizedRequest
from gateway.textnorm import compact

# 每条规则格式：(标签, 权重, 已编译正则)。
# 正则针对「压缩后」的候选值（小写、去注释、折叠空白）运行。
RULES: list[tuple[str, float, re.Pattern]] = [
    # 联合查询注入：union [select] 后紧跟数字、引号、NULL、char()/concat()、系统表名或 @@ 变量等常见列数爆破写法。
    ("union_select", 0.95, re.compile(
        r"\bunion\b[\s(]*\bselect\b[\s(]+"
        r"(?:\d+|'|\"|null\b|char\s*\(|concat\s*\(|group_concat\s*\(|table_name|column_name|@@|\*)"
    )),
    # 时间盲注：sleep()/benchmark()/pg_sleep() 或 MSSQL 的 waitfor delay。
    ("time_based", 0.95, re.compile(r"\b(sleep|benchmark|pg_sleep)\s*\(|waitfor\s+delay")),
    # 报错注入：extractvalue/updatexml 或 floor(rand()) 经典利用函数。
    ("error_based", 0.90, re.compile(r"\b(extractvalue|updatexml)\s*\(|\bfloor\s*\(\s*rand\s*\(")),
    # 堆叠查询：分号后跟破坏性或定义性 SQL 关键字。
    ("stacked_query", 0.90, re.compile(r";\s*(drop|update|insert|delete|alter|create|truncate)\b")),
    # 右侧字面量可能未闭合：在 `login='<input>'` 中，输入
    # `admin' OR '1'='1` 会由原查询末尾自带的引号补全。
    # 因此允许右侧引号缺失（如 '...' = '1 无闭合引号）。
    ("tautology", 0.90, re.compile(
        r"\b(?:or|and)\b\s+(?:"
        r"\d+\s*=\s*\d+"
        r"|'[^']*'\s*=\s*'?[^'\s]*"
        r"|\"[^\"]*\"\s*=\s*\"?[^\"\s]*"
        r"|true\b"
        r")"
    )),
    # 元数据/文件访问：information_schema、load_file()、into outfile/dumpfile。
    ("metadata_access", 0.85, re.compile(
        r"information_schema|\bload_file\s*\(|into\s+(out|dump)file"
    )),
    # 布尔盲注特征：and/or 数字等式，或常见的字符截取/探测函数调用。
    ("boolean_blind", 0.75, re.compile(
        r"\b(and|or)\b\s*\(?\s*\d+\s*=\s*\d+"
        r"|\b(substr|substring|ascii|length|mid|left|right)\s*\("
    )),
    # 数字型上下文：以数字开头，紧跟引号、分号、注释符或 SQL 关键字。
    ("numeric_context", 0.70, re.compile(
        r"^\s*-?\d+\s*(?:['\"]|;|--|#|/\*|\b(and|or|union|select)\b)"
    )),
    # 编码混淆：长十六进制字面量、char()、concat()。
    ("encoding", 0.60, re.compile(r"0x[0-9a-f]{4,}|\bchar\s*\(|\bconcat\s*\(")),
    # 引号不平衡：不通过正则实现（见 _quote_imbalance），此处用永不匹配的模式占位，
    # 保持在 RULES 列表中的位置与权重。
    ("quote_imbalance", 0.60, re.compile(r"__NEVER__")),
    # 注释终止符：-- 注释、# 注释或 /* 块注释起点。
    ("comment_terminator", 0.40, re.compile(r"--\s|#|/\*")),
]

# 默认判定阈值：得分达到该值即判定为 sql。
THRESHOLD = 0.5


def _quote_imbalance(value: str) -> bool:
    """判断文本中单引号或双引号是否出现奇数次（未闭合）。

    未闭合引号通常是攻击者尝试跳出原 SQL 字符串字面量的信号。

    参数：
        value: 候选文本（通常为 decoded 形式）。

    返回：
        单引号数量为奇数或双引号数量为奇数时返回 True。
    """
    single = value.count("'")
    double = value.count('"')
    return (single % 2 == 1) or (double % 2 == 1)


def _match_candidate(candidate: Candidate) -> tuple[list[str], float, dict]:
    """对单个候选文本依次应用全部规则。

    匹配对象取两个视图的并集：
        - skeleton：去掉字面量后的结构骨架（为空时回退到 decoded 小写）；
        - compact(decoded)：保留字面量的去注释压缩文本。
    因为骨架会丢弃字面量，像 ``union select 1`` 这类依赖字面量的规则
    需要同时匹配保留字面量的 compact 形式。

    参数：
        candidate: 待匹配候选对象。

    返回：
        三元组 ``(hits, weights, evidence)``：
            hits 为命中的规则标签列表（同一规则在不同视图/候选命中可能重复）；
            weights 为与 hits 对应的权重列表；
            evidence 为规则标签 -> 原始 decoded 文本的映射。
    """
    text = candidate.skeleton if candidate.skeleton else candidate.decoded.lower()
    compacted = compact(candidate.decoded)
    # skeleton 丢弃字面量用于差异比较；规则还需要保留字面量的去注释形式，
    # 以便 "union select 1" 之类的模式仍能匹配。
    subjects = {text, compacted}

    hits: list[str] = []
    weights: list[float] = []
    evidence: dict = {}

    for tag, weight, pattern in RULES:
        # quote_imbalance 规则不走正则，单独用引号计数判断。
        if tag == "quote_imbalance":
            if _quote_imbalance(candidate.decoded):
                hits.append(tag)
                weights.append(weight)
                evidence[tag] = candidate.decoded
            continue
        # 任一视图命中即视为该规则命中，break 避免同一规则重复计分。
        for subject in subjects:
            if pattern.search(subject):
                hits.append(tag)
                weights.append(weight)
                evidence[tag] = candidate.decoded
                break

    return hits, weights, evidence


class RulesDetector:
    """基于正则规则的 SQL 注入检测器，实现 Detector 协议。

    属性：
        name: 检测器名称，固定为 ``rules``。
        version: 规则版本，默认 ``v0``。
        threshold: 判为 sqli 的分数阈值。
    """

    name = "rules"

    def __init__(self, version: str = "v0", threshold: float = THRESHOLD):
        # version 会写入 DetectionResult.detector_version；threshold 可在配置中覆盖。
        self.version = version
        self.threshold = threshold

    def warmup(self) -> None:
        """规则检测器无需预热，空操作。"""
        return None

    def detect(self, req: NormalizedRequest) -> DetectionResult:
        """对所有候选文本执行规则匹配并汇总评分。

        评分规则：
            - 无命中：score = 0.0；
            - 有命中：score = min(1.0, max(weights) + 0.05 * (len(weights) - 1))，
              即取最高权重作为基础分，每多一个命中（跨候选或跨规则）加 0.05，
              但不超过 1.0。
            得分 >= threshold 时 label 为 ``sqli``，否则 ``benign``。
            证据按候选名分组保存来源位置、命中标签及命中片段。
            hits 去重并排序后返回。

        参数：
            req: 归一化请求对象（使用 req.candidates）。

        返回：
            DetectionResult，包含标签、四舍五入到 4 位的分数、命中标签、
            证据、检测器名称/版本及耗时（毫秒，保留 3 位小数）。

        副作用：
            无外部副作用；仅消耗 CPU 进行正则匹配。
        """
        started = time.perf_counter()
        hits: list[str] = []
        weights: list[float] = []
        evidence: dict = {}

        for candidate in req.candidates:
            candidate_hits, candidate_weights, candidate_evidence = _match_candidate(candidate)
            # 无命中的候选不写入证据，保持记录精简。
            if not candidate_hits:
                continue
            hits.extend(candidate_hits)
            weights.extend(candidate_weights)
            # 以候选名（参数名/JSON 路径/头名）为键保存该候选的证据。
            evidence[candidate.name] = {
                "location": candidate.location,
                "hits": candidate_hits,
                "snippet": candidate_evidence,
            }

        if weights:
            # 基础分取最高权重，每多一个命中加 0.05，封顶 1.0。
            score = min(1.0, max(weights) + 0.05 * (len(weights) - 1))
        else:
            score = 0.0

        latency_ms = (time.perf_counter() - started) * 1000
        return DetectionResult(
            label="sqli" if score >= self.threshold else "benign",
            score=round(score, 4),
            # 多个候选/规则可能产生重复标签，去重并排序后输出。
            hits=sorted(set(hits)),
            evidence=evidence,
            detector_name=self.name,
            detector_version=self.version,
            latency_ms=round(latency_ms, 3),
            attack_type="sqli",
        )
