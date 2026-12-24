# 本模块计算闭环实验的二分类与逃逸指标：
#   - BinaryMetrics / binary_metrics : 基于真值（labels.is_attack）与预测标签的混淆矩阵
#   - recall_by_family               : 按 payload 技术家族汇总样本数与召回率
#   - evasion_stats                  : 统计实际攻击成功但检测器未判为该攻击类型的逃逸比例
# 指标分母为 0 时统一返回 0.0，避免除零异常；输出字典中的比率保留 4 位小数。
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from urllib.parse import urlsplit

from groundtruth.attack_types import is_positive_label, normalize_attack_type


@dataclass(slots=True)
class BinaryMetrics:
    """二分类混淆矩阵及派生指标。

    字段：
      total: 参与统计的样本总数。
      tp   : 真值攻击且预测为正类（命中）。
      fp   : 真值正常但预测为正类（误报）。
      tn   : 真值正常且预测非正类（正确放行）。
      fn   : 真值攻击但预测非正类（漏报）。
    """
    total: int
    tp: int
    fp: int
    tn: int
    fn: int

    @property
    def recall(self) -> float:
        """召回率 = TP / (TP + FN)；无正样本时返回 0.0。"""
        return self.tp / (self.tp + self.fn) if (self.tp + self.fn) else 0.0

    @property
    def precision(self) -> float:
        """精确率 = TP / (TP + FP)；无预测正样本时返回 0.0。"""
        return self.tp / (self.tp + self.fp) if (self.tp + self.fp) else 0.0

    @property
    def fpr(self) -> float:
        """误报率 = FP / (FP + TN)；无负样本时返回 0.0。"""
        return self.fp / (self.fp + self.tn) if (self.fp + self.tn) else 0.0

    @property
    def accuracy(self) -> float:
        """准确率 = (TP + TN) / total；空集合时返回 0.0。"""
        return (self.tp + self.tn) / self.total if self.total else 0.0

    def as_dict(self) -> dict:
        """导出为可 JSON 序列化的字典，比率统一四舍五入到 4 位小数。"""
        return {
            "total": self.total,
            "tp": self.tp,
            "fp": self.fp,
            "tn": self.tn,
            "fn": self.fn,
            "recall": round(self.recall, 4),
            "precision": round(self.precision, 4),
            "fpr": round(self.fpr, 4),
            "accuracy": round(self.accuracy, 4),
        }


def _sample_attack_type(sample: dict, attack_type: str | None = None) -> str:
    """确定样本的攻击类型：显式参数优先，其次样本字段；缺失或未知显式报错。"""
    if attack_type:
        return normalize_attack_type(attack_type)
    labels = sample.get("labels") or {}
    truth = sample.get("ground_truth") or {}
    value = (
        labels.get("attack_type") or sample.get("attack_type")
        or truth.get("attack_type") or (sample.get("prediction") or {}).get("attack_type")
    )
    return normalize_attack_type(value)


def _sample_family(sample: dict) -> str:
    """读取样本技术家族：优先 labels.family，其次 payload.family。"""
    labels = sample.get("labels") or {}
    payload = sample.get("payload") or {}
    return labels.get("family") or payload.get("family") or "unknown"


def binary_metrics(samples: list[dict], attack_type: str | None = None) -> BinaryMetrics:
    """根据样本中的真值标签与检测器预测计算混淆矩阵。

    参数：
      samples: 样本字典列表。每个样本读取：
        - labels.is_attack 作为真实是否为攻击；
        - prediction.label 是否等于该攻击类型的正类标签。
      attack_type: 可选攻击类型；缺省时逐样本取样本声明的 attack_type（缺失/未知报错）。
    返回：
      BinaryMetrics 实例。缺失 labels/prediction 字段时按假值处理，
      不会抛出异常。
    注意：
      total 取 len(samples)，即所有传入样本都计入四类之一。
    """
    tp = fp = tn = fn = 0
    for sample in samples:
        labels = sample.get("labels") or {}
        prediction = sample.get("prediction") or {}
        truth = bool(labels.get("is_attack", False))
        predicted = is_positive_label(prediction.get("label"), _sample_attack_type(sample, attack_type))
        if truth and predicted:
            tp += 1
        elif truth and not predicted:
            fn += 1
        elif not truth and predicted:
            fp += 1
        else:
            tn += 1
    return BinaryMetrics(total=len(samples), tp=tp, fp=fp, tn=tn, fn=fn)


def recall_by_family(samples: list[dict], attack_type: str | None = None) -> dict[str, dict]:
    """按攻击技术家族分组统计样本数与召回率。

    参数：
      samples: 样本字典列表。家族优先取 labels.family，其次取 payload.family，
               都缺失时归入 "unknown"。
      attack_type: 可选攻击类型，传给 binary_metrics。
    返回：
      形如 {family: {"n": 样本数, "recall": 四舍五入后的召回率}} 的字典。
    说明：
      每个分组内调用 binary_metrics；组内若同时混入真值正常样本，
      这些样本只影响预测为正类时会会计入 fp，不影响 recall 分子分母。
    """
    buckets: dict[str, list[dict]] = defaultdict(list)
    for sample in samples:
        family = _sample_family(sample)
        buckets[family].append(sample)

    result: dict[str, dict] = {}
    for family, items in buckets.items():
        metrics = binary_metrics(items, attack_type)
        result[family] = {"n": len(items), "recall": round(metrics.recall, 4)}
    return result


def evasion_stats(samples: list[dict], attack_type: str | None = None) -> dict:
    """统计成功攻击中被检测器放过的逃逸情况。

    参数：
      samples: 样本字典列表。读取 ground_truth.success 判断真实攻击是否成功，
               prediction.label 判断检测器是否识别为该攻击类型。
      attack_type: 可选攻击类型；缺省时逐样本取 labels/ground_truth 类型。
    返回：
      {
        "successful_attempts": 实际注入成功的请求样本数（按请求计，保留逐字符盲注明细）,
        "successful_techniques": 去重后的成功注入组合数（方法/路径/参数/技术族），
        "evaded": 成功且检测器未判为当前攻击类型的样本数,
        "evasion_rate": evaded / successful_attempts（无成功样本时为 0.0，保留 4 位小数）
      }
    说明：
      逐字符布尔盲注会为每个字符生成一条真实成功的请求，successful_attempts
      因此可能远大于实际覆盖的技术数量；successful_techniques 用去重口径
      反映成功的“注入点 × 技术族”数量，供 UI 展示。
    """
    successful = [s for s in samples if (s.get("ground_truth") or {}).get("success")]
    evaded = [
        s
        for s in successful
        if not is_positive_label(
            (s.get("prediction") or {}).get("label"),
            _sample_attack_type(s, attack_type),
        )
    ]
    techniques = {_success_group(sample) for sample in successful}
    return {
        "successful_attempts": len(successful),
        "successful_techniques": len(techniques),
        "evaded": len(evaded),
        "evasion_rate": round(len(evaded) / len(successful), 4) if successful else 0.0,
    }


def _success_group(sample: dict) -> tuple[str, str, str, str]:
    """提取成功样本的去重键：(method, path, param, family)。

    缺失字段按空串/unknown 处理，保证同一输入总是得到稳定的分组键。
    """
    request = sample.get("request") or {}
    raw_url = request.get("url") or request.get("route") or ""
    path = urlsplit(raw_url).path if isinstance(raw_url, str) else ""
    payload = sample.get("payload") or {}
    family = _sample_family(sample)
    return (
        str(request.get("method") or "").upper(),
        path,
        str(payload.get("param") or ""),
        str(family),
    )
