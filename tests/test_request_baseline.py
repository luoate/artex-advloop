from __future__ import annotations

# 测试目标：验证 loop.cli 的 request-baseline 命令端到端行为。
# 覆盖：
#   - 读取 captures.jsonl（抓包，含 body_b64）与 cases.jsonl（标注用例），按输入位置分组统计检测指标；
#   - 无标签用例被排除并计入 excluded.pending_label；
#   - 服务端结果按 outcomes 分类统计（unknown / not_observed）；
#   - 离线运行：整个过程不得发起任何网络连接（通过 monkeypatch 拦截 socket.connect 验证）；
#   - 归档落盘时脱敏，敏感值（cookie、请求体中的原始值）不得写入 samples.jsonl；
#   - evaluate 重新评估归档结果应与原报告一致（可复现/冻结）；
#   - 抓包文件被篡改后，摘要（capture_sha256）校验失败，命令报错且不生成新归档。

import base64
import json
from hashlib import sha256

from typer.testing import CliRunner

from loop.cli import app


def test_request_baseline_groups_scored_inputs_and_freezes_capture(tmp_path, monkeypatch):
    """测试 request-baseline：按位置分组打分、离线脱敏归档、抓包摘要冻结与篡改检测。

    构造：
      - captures.jsonl 含一条 POST /search 表单抓包（content-type 为 urlencoded，cookie 带敏感令牌，
        body_b64 为 "q=O%27Reilly" 的 base64）；
      - cases.jsonl 含三条用例：
          1) captured-form：带 request_label=benign 等标签，并带 capture_sha256 指向上面的抓包行；
          2) inline-json：带标签，请求内联给出 JSON body（含 O'Reilly），request_id 为 inline-json；
          3) pending-query：无标签（待标注），GET 带 query 参数；
      - 用 monkeypatch 拦截 socket.socket.connect，任何网络访问都会直接失败。
    预期：
      - 命令退出码 0，输出 JSON 报告；
      - body-form 与 body-json 组各产生 1 个假阳性（fp==1），body-json 组无攻击样本所以 recall 为 None；
      - query 组因用例待标注被排除（excluded.pending_label==1）；
      - 服务端 outcomes：unknown 1 个、not_observed 2 个；
      - 重新 evaluate 归档得到的报告与原报告一致；
      - 归档 samples.jsonl 中不含敏感内容 "test-session-token" 与 "O'Reilly"；
      - 篡改 captures.jsonl（把 method 改为 GET）后再次运行，因摘要不匹配而失败，且新归档目录不会被创建。
    """
    captures = tmp_path / "captures.jsonl"
    # 构造一条抓包记录：请求体使用 base64 编码保存
    capture_line = json.dumps(
        {
            "request_id": "captured-form",
            "method": "POST",
            "path": "/search",
            "headers": {
                "content-type": "application/x-www-form-urlencoded",
                "cookie": "test-session-token",
            },
            "body_b64": base64.b64encode(b"q=O%27Reilly").decode("ascii"),
        }
    )
    captures.write_text(capture_line + "\n", encoding="utf-8")
    # 公共标签字段：标明 benign / 来源 / 版本
    label = {"request_label": "benign", "label_source": "curated_case", "label_version": "test-v1"}
    cases = [
        {
            # 第一条引用外部抓包：通过 sha256 冻结抓包行内容
            **label,
            "request_id": "captured-form",
            "capture_sha256": sha256(capture_line.encode("utf-8")).hexdigest(),
            "request": {"route": "/search"},
        },
        {
            # 第二条为内联 JSON 请求体
            **label,
            "request_id": "inline-json",
            "request": {
                "method": "POST",
                "route": "/search",
                "content_type": "application/json",
                "body": json.dumps({"filters": [{"name": "O'Reilly"}]}),
            },
        },
        {
            # 第三条没有标签，属于待标注样本，应被排除在指标计算之外
            "request_id": "pending-query",
            "request": {"method": "GET", "route": "/search", "query": {"tag": ["books", "music"]}},
        },
    ]
    cases_file = tmp_path / "cases.jsonl"
    # 每行一个 JSON 用例写入 cases.jsonl
    cases_file.write_text("".join(json.dumps(case) + "\n" for case in cases), encoding="utf-8")

    def fail_on_network(*args, **kwargs):
        # 若基线流程试图联网，立即让测试失败，确保完全离线
        raise AssertionError("request baseline attempted to connect to a server")

    # 拦截底层 socket 连接以证明命令不依赖网络
    monkeypatch.setattr("socket.socket.connect", fail_on_network)
    runner = CliRunner()
    archive = tmp_path / "archive"
    # 命令参数：用例文件 归档目录 --captures 抓包文件
    command = ["request-baseline", str(cases_file), str(archive), "--captures", str(captures)]
    result = runner.invoke(app, command)
    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    # 按输入位置分组的检测指标
    groups = report["detection_by_location"]
    # 表单与 JSON 请求体各出现 1 个假阳性（正常内容被误报）
    assert groups["body-form"]["fp"] == groups["body-json"]["fp"] == 1
    # body-json 组没有正样本，召回率无法计算，应为 None
    assert groups["body-json"]["recall"] is None
    # 待标注样本被排除，计数为 1
    assert groups["query"]["excluded"]["pending_label"] == 1
    # 服务端结果分类：1 条 unknown、2 条 not_observed
    assert report["server"]["outcomes"]["unknown"] == 1
    assert report["server"]["outcomes"]["not_observed"] == 2
    # 对归档重新执行 evaluate，结果应与原报告完全相同
    assert json.loads(runner.invoke(app, ["evaluate", str(archive)]).output) == report

    # 归档的样本文件中不得泄露 cookie 令牌与实际请求值
    archived = (archive / "samples.jsonl").read_text(encoding="utf-8")
    assert "test-session-token" not in archived
    assert "O'Reilly" not in archived

    # 篡改抓包：把 method 从 POST 改成 GET，使内容与冻结摘要不再匹配
    changed = json.loads(capture_line)
    changed["method"] = "GET"
    captures.write_text(json.dumps(changed) + "\n", encoding="utf-8")
    new_archive = tmp_path / "new-archive"
    # 复用同一命令，仅替换归档目录
    command[2] = str(new_archive)
    result = runner.invoke(app, command)
    # 摘要不匹配应导致非零退出码并给出明确错误信息
    assert result.exit_code != 0
    assert "does not match its frozen digest" in result.output
    # 校验失败时不应生成新的归档目录
    assert not new_archive.exists()
