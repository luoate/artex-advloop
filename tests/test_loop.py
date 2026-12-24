from __future__ import annotations

# 测试目标：验证演化闭环（loop）中的评估指标与变异算子。
# 覆盖：
#   - binary_metrics 的混淆矩阵计数及 recall / precision / fpr 计算；
#   - evasion_stats 对“绕过成功”样本的统计（成功尝试数、逃逸数、逃逸率）；
#   - mutate 变异算子能生成编码/大小写变体，且结果是确定性的（可复现）。

from loop.evaluate import binary_metrics, evasion_stats
from loop.mutations import mutate


def _sample(is_attack: bool, predicted: bool, success: bool = False, family: str = "union") -> dict:
    """构造一条最小评估样本。

    参数：
      is_attack：真实标签是否为攻击（写入 labels.is_attack）；
      predicted：检测器是否判定为攻击，决定 prediction.label 为 "sqli" 或 "benign"；
      success：该攻击是否在靶场上实际成功；
      family：SQL 注入家族名称，同时在 labels 与 payload 中体现。
    返回：符合 evaluate 模块期望结构的样本字典。
    """
    return {
        "attack_type": "sqli",
        "labels": {"is_attack": is_attack, "attack_type": "sqli", "family": family, "success": success},
        # 预测为攻击时标签为 sqli，否则为 benign
        "prediction": {"label": "sqli" if predicted else "benign", "attack_type": "sqli"},
        "ground_truth": {"success": success, "attack_type": "sqli"},
        "payload": {"family": family},
    }


def test_binary_metrics_counts_confusion_matrix():
    """测试二分类指标：覆盖 TP、FN、FP、TN 各一个的完整混淆矩阵。

    构造：4 条样本分别对应 (攻击,预测攻击)=TP、(攻击,预测正常)=FN、(正常,预测攻击)=FP、(正常,预测正常)=TN。
    预期：四项计数均为 1；recall=1/2=0.5，precision=1/2=0.5，fpr=1/2=0.5。
    """
    samples = [
        _sample(True, True),
        _sample(True, False),
        _sample(False, True),
        _sample(False, False),
    ]
    metrics = binary_metrics(samples)
    # 混淆矩阵四项各为 1
    assert (metrics.tp, metrics.fn, metrics.fp, metrics.tn) == (1, 1, 1, 1)
    # 召回率 = TP/(TP+FN) = 0.5
    assert metrics.recall == 0.5
    # 精确率 = TP/(TP+FP) = 0.5
    assert metrics.precision == 0.5
    # 假阳性率 = FP/(FP+TN) = 0.5
    assert metrics.fpr == 0.5


def test_evasion_stats_counts_successful_uncaught():
    """测试逃逸统计：只在“攻击成功且未被检测到”时计为逃逸。

    构造 3 条样本：
      1) 成功且未检测到 -> 计为逃逸；
      2) 成功但被检测到 -> 不算逃逸；
      3) 未成功且未检测到 -> 不计入成功尝试。
    预期：successful_attempts=2，evaded=1，evasion_rate=1/2=0.5。
    """
    samples = [
        _sample(True, False, success=True),
        _sample(True, True, success=True),
        _sample(True, False, success=False),
    ]
    stats = evasion_stats(samples)
    # 有 2 次攻击实际成功（第 1、2 条）
    assert stats["successful_attempts"] == 2
    # 其中仅第 1 条同时逃过检测
    assert stats["evaded"] == 1
    # 逃逸率 = 逃逸数 / 成功尝试数 = 1/2
    assert stats["evasion_rate"] == 0.5


def test_mutation_produces_encoded_and_case_variants():
    """测试变异算子：应用 url_encode_once 与 case 后生成不同的变体。

    输入：payload "1 UNION SELECT 1"，算子列表 ["url_encode_once", "case"]。
    预期：
      - 至少存在一个包含 URL 编码片段（%20 或 %27）的变体；
      - 所有变体都不等于原始 payload（即确实发生了变异）。
    """
    variants = mutate("1 UNION SELECT 1", ["url_encode_once", "case"])
    # url_encode_once 应对空格/引号等字符做百分号编码
    assert any("%20" in variant or "%27" in variant for variant in variants)
    # 每个输出变体都应区别于原始输入
    assert all(variant != "1 UNION SELECT 1" for variant in variants)


def test_mutation_operators_are_deterministic():
    """测试变异确定性：同一输入、默认算子两次调用必须得到完全相同结果。

    目的：保证基线评估可复现，避免随机性导致结果漂移。
    """
    assert mutate("1 OR 1=1--") == mutate("1 OR 1=1--")
