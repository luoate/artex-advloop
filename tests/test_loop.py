from __future__ import annotations

from loop.evaluate import binary_metrics, evasion_stats
from loop.mutations import mutate


def _sample(is_attack: bool, predicted: bool, success: bool = False, family: str = "union") -> dict:
    return {
        "labels": {"is_attack": is_attack, "sqli_family": family, "success": success},
        "detection": {"label": "sqli" if predicted else "benign"},
        "ground_truth": {"success": success},
        "payload": {"family": family},
    }


def test_binary_metrics_counts_confusion_matrix():
    samples = [
        _sample(True, True),
        _sample(True, False),
        _sample(False, True),
        _sample(False, False),
    ]
    metrics = binary_metrics(samples)
    assert (metrics.tp, metrics.fn, metrics.fp, metrics.tn) == (1, 1, 1, 1)
    assert metrics.recall == 0.5
    assert metrics.precision == 0.5
    assert metrics.fpr == 0.5


def test_evasion_stats_counts_successful_uncaught():
    samples = [
        _sample(True, False, success=True),
        _sample(True, True, success=True),
        _sample(True, False, success=False),
    ]
    stats = evasion_stats(samples)
    assert stats["successful_attempts"] == 2
    assert stats["evaded"] == 1
    assert stats["evasion_rate"] == 0.5


def test_mutation_produces_encoded_and_case_variants():
    variants = mutate("1 UNION SELECT 1", ["url_encode_once", "case"])
    assert any("%20" in variant or "%27" in variant for variant in variants)
    assert all(variant != "1 UNION SELECT 1" for variant in variants)


def test_mutation_operators_are_deterministic():
    assert mutate("1 OR 1=1--") == mutate("1 OR 1=1--")
