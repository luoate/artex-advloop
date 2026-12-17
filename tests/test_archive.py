# 测试模块：归档与离线评估 CLI（loop archive / loop evaluate）
# 测试目标：
#   1. archive 命令把样本写入归档目录并生成清单（含 samples_sha256），同时脱敏请求中的敏感字段；
#   2. evaluate 命令基于归档独立重算检测指标（TP/FP/FN、端到端检出率、服务端结果统计），
#      且过程完全离线、结果可复现；
#   3. 归档内容被篡改（字节变化）时评估必须拒绝，重复 request_id 时归档必须失败且不发布目录；
#   4. 兼容旧版 JSONL 报告的字段结构；
#   5. 战役列表按 started_at 而不是文件修改时间排序（覆盖回填导致 mtime 颠倒的回归场景）。
from __future__ import annotations

import json
from pathlib import Path

from pytest import fixture
from typer.testing import CliRunner

from loop.cli import app


@fixture
def archive_inputs(tmp_path: Path) -> tuple[Path, Path, Path]:
    # 构造归档测试所需的三件套：元数据文件、样本输入文件路径、归档输出目录。
    # 元数据描述战役来源、网关模式和检测器版本，供 archive 命令写入清单。
    metadata = tmp_path / "metadata.json"
    metadata.write_text(
        json.dumps(
            {
                "campaign_id": "offline-test",
                "source": "fixture",
                "lab_id": "example",
                "lab_profile": "default",
                "gateway_mode": "block",
                "detector": {"name": "rules", "version": "v0", "threshold": 0.5},
                "baseline_version": None,
            }
        ),
        encoding="utf-8",
    )
    return metadata, tmp_path / "input.jsonl", tmp_path / "archive"


def test_archive_cli_recomputes_independent_metrics(archive_inputs, monkeypatch):
    """测试 archive 与 evaluate 的端到端离线评估流程。

    构造：四条形态各异的样本——
      - normal：正常带请求/标签/预测的记录（benign 标签、被判为 sqli，FP；经网关拦截）；
      - missing-evidence：人类复核标注为 sqli、预测为 sqli 且已转发的记录（TP）；
      - legacy：旧版 schema（labels/detection/ground_truth）记录，缺少新的标注字段，应作为待标注被排除；
      - timeout：预测报错 timeout 的记录，应作为预测缺失/失败被排除，但服务端结果能给出 success 计数。
    预期：
      - archive 输出带 samples_sha256 的 JSON，归档样本已去除 cookie/token/body 等敏感内容；
      - 即使把 socket.connect 替换为一调用就报错的函数，evaluate 仍能成功（证明完全离线）；
      - 重复 evaluate 输出完全一致（可复现）；
      - 检测指标 total=2,tp=1,fp=1,fn=0，排除项分别为 pending_label=1 与 missing_or_failed_prediction=1；
      - end_to_end_detection_rate=0.5，服务端 sqli_outcomes 与 not_observed、sqli_confirmed 统计正确。
    """
    metadata, samples, destination = archive_inputs
    # 样本覆盖：正常指标、缺证据、旧版字段、预测超时四种边界情况
    rows = [
        {
            "request_id": "normal",
            "request": {
                "method": "GET",
                "route": "/search",
                "headers": {"cookie": "test-cookie"},
                "body_b64": "test-body",
                "url": "/search?token=test-token",
            },
            "request_label": "benign",
            "label_source": "curated_case",
            "label_version": "1",
            "prediction": {"label": "sqli", "score": 0.8},
            "gateway_action": "blocked",
        },
        {
            "request_id": "missing-evidence",
            "request_label": "sqli",
            "label_source": "human_review",
            "label_version": "1",
            "prediction": {"label": "sqli"},
            "gateway_action": "forwarded",
        },
        {
            "request_id": "legacy",
            "labels": {"is_attack": True, "success": True},
            "detection": {"label": "sqli"},
            "ground_truth": {"success": True},
        },
        {
            "request_id": "timeout",
            "request_label": "sqli",
            "label_source": "curated_case",
            "label_version": "1",
            "prediction": {"error": "timeout"},
            "gateway_action": "forwarded",
            "server_outcome": "failure",
            "evidence_ref": "fixture-evidence",
        },
    ]
    samples.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    runner = CliRunner()
    # 调用 archive 子命令：元数据 + 样本输入 + 归档输出目录
    created = runner.invoke(app, ["archive", str(metadata), str(samples), str(destination)])
    assert created.exit_code == 0, created.output
    # 归档输出应包含样本文件哈希，便于后续校验完整性
    assert json.loads(created.output)["samples_sha256"]
    saved = (destination / "samples.jsonl").read_text(encoding="utf-8")
    # 敏感字段（cookie、URL token、body）必须在归档时被脱敏
    assert "test-cookie" not in saved
    assert "test-token" not in saved
    assert "test-body" not in saved

    # 替换 socket 连接：任何网络访问都会立刻抛出断言错误，验证评估为纯离线
    def fail_on_network(*args, **kwargs):
        raise AssertionError("offline evaluation attempted a network request")

    monkeypatch.setattr("socket.socket.connect", fail_on_network)
    first = runner.invoke(app, ["evaluate", str(destination)])
    assert first.exit_code == 0, first.output
    # 二次评估输出必须与首次完全一致，保证指标可复现
    assert runner.invoke(app, ["evaluate", str(destination)]).output == first.output
    report = json.loads(first.output)
    detection = report["detection"]
    # 仅两条有效样本：一真阳性一假阳性；两条被排除（待标注 1、预测失败 1）
    assert (detection["total"], detection["tp"], detection["fp"], detection["fn"]) == (2, 1, 1, 0)
    assert detection["excluded"] == {"pending_label": 1, "missing_or_failed_prediction": 1}
    # 端到端检出率 = 被检出且成功的样本比例 = 1/2
    assert detection["end_to_end_detection_rate"] == 0.5
    # 服务端成功/失败/未知/未观测统计；旧版样本未观测到服务端结果
    assert report["server"]["sqli_outcomes"] == {
        "success": 0, "failure": 1, "unknown": 1, "not_observed": 0,
    }
    assert report["server"]["outcomes"]["not_observed"] == 1
    # 已确认的 sqli 成功注入计数为 1（timeout 样本的 ground_truth success）
    assert report["server"]["sqli_confirmed"] == 1


def test_evaluation_rejects_changed_sample_bytes(archive_inputs):
    """测试归档后样本字节被改动时，evaluate 必须因清单哈希不匹配而拒绝。

    构造：先归档一条最小样本（无标签无预测，fpr 为 None），随后向 samples.jsonl
    追加一个换行字节（模拟篡改/损坏）。
    预期：首次评估成功且 fpr 为 None（分母为零）；篡改后评估退出码非零，
    错误输出包含 "does not match manifest"。
    """
    metadata, samples, destination = archive_inputs
    samples.write_text('{"request_id":"test"}\n', encoding="utf-8")
    runner = CliRunner()
    assert runner.invoke(app, ["archive", str(metadata), str(samples), str(destination)]).exit_code == 0
    # 空样本无有效标签，假阳性率无法定义应为 None
    assert json.loads(runner.invoke(app, ["evaluate", str(destination)]).output)["detection"]["fpr"] is None
    # 篡改归档文件：追加一个换行符，使内容与清单记录的哈希不一致
    with (destination / "samples.jsonl").open("ab") as handle:
        handle.write(b"\n")
    result = runner.invoke(app, ["evaluate", str(destination)])
    assert result.exit_code != 0
    assert "does not match manifest" in result.output


def test_archive_rejects_duplicate_request_ids_without_publishing(archive_inputs):
    """测试存在重复 request_id 时归档失败且不会发布输出目录。

    构造：输入两行相同 request_id 的样本。
    预期：archive 退出码非零、提示 "duplicate request_id"，且归档目标目录未被创建
    （确保失败时不留下半成品目录）。
    """
    metadata, samples, destination = archive_inputs
    samples.write_text('{"request_id":"duplicate"}\n' * 2, encoding="utf-8")
    result = CliRunner().invoke(app, ["archive", str(metadata), str(samples), str(destination)])
    assert result.exit_code != 0
    assert "duplicate request_id" in result.output
    assert not destination.exists()


def test_evaluate_preserves_legacy_jsonl_report(tmp_path):
    """测试 evaluate 对旧版 JSONL 样本仍输出兼容字段结构。

    构造：一条只含 labels.is_attack=false 与 detection.label=sqli 的旧格式样本。
    预期：退出码为 0；报告顶层键顺序保持为 detection、recall_by_family、evasion；
    检测结果为假阳性 fp=1。
    """
    samples = tmp_path / "legacy.jsonl"
    samples.write_text(
        '{"labels":{"is_attack":false},"detection":{"label":"sqli"}}\n', encoding="utf-8"
    )
    result = CliRunner().invoke(app, ["evaluate", str(samples)])
    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    # 旧版报告字段顺序必须保持兼容
    assert list(report) == ["detection", "recall_by_family", "evasion"]
    assert report["detection"]["fp"] == 1


def test_campaign_list_orders_by_started_at_not_file_mtime(tmp_path, monkeypatch):
    """回归测试：战役列表应按 started_at 而非文件修改时间排序。

    构造：两个战役文件 c-old（started_at 更早）和 c-new（更晚），并用 os.utime
    把更早文件的时间戳改到未来 60 秒，模拟“回填旧档后 mtime 反而更新”的场景。
    预期：list_campaigns 返回顺序仍为 ["c-new", "c-old"]。
    """
    import os
    import time

    from loop import automation

    older = tmp_path / "c-old.json"
    newer = tmp_path / "c-new.json"
    older.write_text(json.dumps({"campaign_id": "c-old", "started_at": "2026-12-11T00:00:00+00:00"}), encoding="utf-8")
    newer.write_text(json.dumps({"campaign_id": "c-new", "started_at": "2026-12-12T00:00:00+00:00"}), encoding="utf-8")
    # 模拟回填操作在较新归档之后又改动了较旧归档的 mtime
    os.utime(older, (time.time() + 60, time.time() + 60))
    # 将战役目录重定向到临时目录，隔离真实数据
    monkeypatch.setattr(automation, "CAMPAIGN_DIR", str(tmp_path))

    assert [item["campaign_id"] for item in automation.list_campaigns()] == ["c-new", "c-old"]
