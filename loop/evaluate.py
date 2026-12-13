from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass


@dataclass(slots=True)
class BinaryMetrics:
    total: int
    tp: int
    fp: int
    tn: int
    fn: int

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if (self.tp + self.fn) else 0.0

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if (self.tp + self.fp) else 0.0

    @property
    def fpr(self) -> float:
        return self.fp / (self.fp + self.tn) if (self.fp + self.tn) else 0.0

    @property
    def accuracy(self) -> float:
        return (self.tp + self.tn) / self.total if self.total else 0.0

    def as_dict(self) -> dict:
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


def binary_metrics(samples: list[dict]) -> BinaryMetrics:
    tp = fp = tn = fn = 0
    for sample in samples:
        labels = sample.get("labels") or {}
        detection = sample.get("detection") or {}
        truth = bool(labels.get("is_attack", labels.get("success", False)))
        predicted = detection.get("label") == "sqli"
        if truth and predicted:
            tp += 1
        elif truth and not predicted:
            fn += 1
        elif not truth and predicted:
            fp += 1
        else:
            tn += 1
    return BinaryMetrics(total=len(samples), tp=tp, fp=fp, tn=tn, fn=fn)


def recall_by_family(samples: list[dict]) -> dict[str, dict]:
    buckets: dict[str, list[dict]] = defaultdict(list)
    for sample in samples:
        family = (sample.get("labels") or {}).get("sqli_family") or (sample.get("payload") or {}).get("family", "unknown")
        buckets[family].append(sample)

    result: dict[str, dict] = {}
    for family, items in buckets.items():
        metrics = binary_metrics(items)
        result[family] = {"n": len(items), "recall": round(metrics.recall, 4)}
    return result


def evasion_stats(samples: list[dict]) -> dict:
    successful = [s for s in samples if (s.get("ground_truth") or {}).get("success")]
    evaded = [
        s
        for s in successful
        if (s.get("detection") or {}).get("label") != "sqli"
    ]
    return {
        "successful_attempts": len(successful),
        "evaded": len(evaded),
        "evasion_rate": round(len(evaded) / len(successful), 4) if successful else 0.0,
    }
