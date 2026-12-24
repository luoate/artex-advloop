from __future__ import annotations

# 测试目标：验证 loop.cli 的 text-baseline 命令：从 CSV 文本数据集生成离线检测基线并封存报告。
# 覆盖：
#   - CSV 读取与去重/排除规则：训练来源（source=train_dataset_valid.json）被排除；
#     去除首尾空白后相同的文本视为重复并去重；待标注（无标签）计入 pending_label；
#   - 离线运行：过程不得发起任何网络连接（monkeypatch 拦截 socket.connect）；
#   - 归档内容包括数据集摘要（sha256）与计数，report.json 与 stdout 输出一致，evaluate 可复现；
#   - 归档 samples.jsonl 需去除原文（不能包含原始文本），仅保留脱敏后的标识；
#   - 标签冲突（相同文本给出不同标签）应报错且不生成归档。

import csv
import json
from hashlib import sha256

from typer.testing import CliRunner

from loop.cli import app


def test_text_baseline_scores_csv_and_seals_offline_report(tmp_path, monkeypatch):
    """测试 text-baseline 的完整流程：CSV 打分、去重排除、离线封存与可复现评估。

    构造：写入 samples.csv，列 (source, text, label) 包含 5 条数据行：
      - valid / "O'Reilly" / 0；
      - valid / " O'Reilly " / 0（去空白后与上一条重复，应被去重）；
      - reviewed / "multiline\\nfixture" / 1（多行文本）；
      - train_dataset_valid.json / "training example" / 0（训练来源，应被排除）；
      - valid / " training example " / 0（与训练来源文本相同，也应被排除）。
    预期：
      - 命令退出码为 0，输出 JSON 报告；
      - 数据集 sha256 与文件实际字节一致；
      - counts：input=5，excluded_training_source_or_duplicate=2，duplicates=1，evaluated=2；
      - 真实规则在默认阈值下会把普通撇号误报：fp=1、fn=1；
      - excluded.pending_label=0，server.outcomes.not_observed=2，attack_success_rate=None；
      - archive/report.json 与命令输出一致，evaluate 结果与之相同；
      - samples.jsonl 中不含原始文本（"O'Reilly"、"multiline"），request_id 仅为 csv-00000001 与 csv-00000003。
    """
    dataset = tmp_path / "samples.csv"
    # 写入测试用 CSV：包含重复、训练来源文本、多行文本等边界场景
    with dataset.open("w", encoding="utf-8", newline="") as handle:
        csv.writer(handle).writerows(
            [
                ("source", "text", "label"),
                ("valid", "O'Reilly", "0"),
                ("valid", " O'Reilly ", "0"),
                ("reviewed", "multiline\nfixture", "1"),
                ("train_dataset_valid.json", "training example", "0"),
                ("valid", " training example ", "0"),
            ]
        )

    def fail_on_network(*args, **kwargs):
        # 若基线流程尝试联网则直接报错，确保离线
        raise AssertionError("text baseline attempted to connect to a server")

    # 拦截 socket 连接验证整个命令完全离线
    monkeypatch.setattr("socket.socket.connect", fail_on_network)
    runner = CliRunner()
    archive = tmp_path / "archive"
    result = runner.invoke(app, ["text-baseline", str(dataset), str(archive)])
    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    metadata = report["archive"]["text_dataset"]
    # 归档记录的数据集摘要必须与实际文件字节的 sha256 一致
    assert metadata["sha256"] == sha256(dataset.read_bytes()).hexdigest()
    # 各项计数：输入 5 行；训练来源/重复排除 2 条；重复 1 条；实际评估 2 条
    assert metadata["counts"] == {
        "input": 5, "excluded_training_source_or_duplicate": 2, "duplicates": 1, "evaluated": 2,
    }
    # 真实规则在默认阈值下会把普通撇号识别为问题（误报）：fp=1。
    assert report["detection"]["fp"] == 1
    assert report["detection"]["fn"] == 1
    # 没有待标注样本
    assert report["detection"]["excluded"]["pending_label"] == 0
    # 两条被评估样本都没有服务端观测结果；成功率无法计算为 None
    assert report["server"]["outcomes"]["not_observed"] == 2
    assert report["server"]["attack_success_rate"] is None
    # 归档报告与命令输出一致，evaluate 重新评估结果也可复现
    assert json.loads((archive / "report.json").read_text(encoding="utf-8")) == report
    assert json.loads(runner.invoke(app, ["evaluate", str(archive)]).output) == report

    # 归档样本不得保存原始文本内容，只保留脱敏后的结构
    samples_bytes = (archive / "samples.jsonl").read_bytes()
    assert b"O'Reilly" not in samples_bytes
    assert b"multiline" not in samples_bytes
    # 被评估样本的 request_id 按 CSV 中的行序编号（第 1 条与第 3 条数据）
    ids = [json.loads(line)["request_id"] for line in samples_bytes.splitlines()]
    assert ids == ["csv-00000001", "csv-00000003"]


def test_text_baseline_rejects_conflicting_labels(tmp_path):
    """测试标签冲突检测：相同文本被标注为不同标签时应拒绝处理。

    构造：CSV 中两行文本均为 "example"，但 label 分别为 0 和 1。
    预期：
      - 命令以非零退出码失败；
      - 错误信息包含 "conflicting labels in CSV records 1 and 2"；
      - 不会创建归档目录。
    """
    dataset = tmp_path / "samples.csv"
    dataset.write_text("source,text,label\nsource-a,example,0\nsource-b,example,1\n", encoding="utf-8")
    archive = tmp_path / "archive"
    result = CliRunner().invoke(app, ["text-baseline", str(dataset), str(archive)])
    assert result.exit_code != 0
    # 明确指出冲突发生在第 1、2 条记录
    assert "conflicting labels in CSV records 1 and 2" in result.output
    # 失败时不得留下半成品归档
    assert not archive.exists()
