# 本模块提供闭环实验工具包的 Typer 命令行入口，包含以下子命令：
#   campaign        : 打印解析后的 campaign YAML 配置
#   capture         : 从网关/攻击记录中提取指定攻击类型 payload
#   replay          : 将 payload 经检测网关回放并生成样本
#   archive         : 将本地 metadata 与 samples 冻结为评估档案
#   text-baseline   : SQLi 专用规则 v0 文本基准（隔离的 SOLi 遗留工具）
#   request-baseline: SQLi 专用规则 v0 HTTP 基准（隔离的 SQLi 遗留工具）
#   evaluate        : 评估离线档案目录
#   mutate-payload  : 输出 SQLi payload 的确定性变异变体（SQLi 专用）
#   gt-demo         : SQLi 专用演示：发送正常请求 + 注入请求并打印真值判定
#   pipeline        : SQLi 专用演示：采集基线、回放、回填真值、计算指标
# 错误约定：归档/基线/评估类命令捕获 (OSError, ValueError) 并转换为
# typer.BadParameter，以用户友好的参数错误退出；JSON 结果输出到标准输出（UTF-8，
# ensure_ascii=False）。
from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

import httpx
import typer

from groundtruth.collector import GeneralLogProvider, endpoint_key
from groundtruth.criteria import confirm_truth
from loop import orchestrator
from loop.archive import create_archive, evaluate_archive
from loop.campaign import CampaignConfig
from loop.migrate_attack_types import migrate_root
from loop.mutations import mutate
from loop.request_baseline import run_request_baseline
from loop.text_baseline import run_text_baseline

app = typer.Typer(
    help="ARTEX adversarial loop toolkit（通用闭环命令；text-baseline/request-baseline/"
         "mutate-payload/gt-demo/pipeline 为 SQLi 专用隔离工具或演示命令）"
)


@app.command()
def campaign(config: str = typer.Argument(..., help="campaign YAML path")) -> None:
    """显示解析后的 campaign 配置（含默认值补齐结果）。

    参数：
      config: campaign YAML 文件路径。
    输出：
      以 UTF-8 JSON（indent=2）打印配置。注意这里使用 cfg.__dict__ 而非 asdict，
      嵌套 dataclass 通过 default=str 退化为其 repr 字符串，仅用于人工查看。
    异常：
      配置无效时由 CampaignConfig.from_yaml 抛出异常，由 Typer 传给用户。
    """
    cfg = CampaignConfig.from_yaml(config)
    typer.echo(json.dumps(cfg.__dict__, ensure_ascii=False, indent=2, default=str))


@app.command()
def capture(
    records: str,
    out: str,
    attack_type: str = typer.Option(..., "--attack-type", help="attack type id（必填）"),
) -> None:
    """从网关记录中提取指定攻击类型的 payload。

    参数：
      records    : 输入记录文件路径。
      out        : 输出 payload JSONL 路径。
      attack_type: 攻击类型 ID（必填，例如 sqli/xss/ssrf）。
    输出：
      打印 capture 结果摘要 JSON（记录数、payload 数、家族直方图）。
    """
    try:
        result = orchestrator.capture(records, out, attack_type=attack_type)
    except (OSError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(json.dumps(result, ensure_ascii=False, indent=2))


@app.command()
def replay(
    payloads: str,
    out: str,
    gateway: str = typer.Option("http://127.0.0.1:8080", help="detection gateway URL"),
    campaign_id: str = typer.Option(..., help="campaign id"),
    lab_id: str = typer.Option(..., help="lab id"),
) -> None:
    """通过检测网关回放已采集的 payload。

    参数：
      payloads   : payload JSONL 路径。
      out        : 输出样本 JSONL 路径。
      gateway    : 检测网关 URL，默认本机 8080。
      campaign_id: campaign 标识（必填）。
      lab_id     : 目标实验室标识（必填）。
    输出：
      打印回放摘要 JSON（payload 数与样本数）。
    """
    typer.echo(
        json.dumps(
            orchestrator.replay(
                payloads, out, gateway_url=gateway, campaign_id=campaign_id, lab_id=lab_id
            ),
            ensure_ascii=False,
            indent=2,
        )
    )


@app.command()
def archive(metadata: Path, samples: Path, destination: Path) -> None:
    """将本地样本记录与元数据封存为评估档案目录。

    参数：
      metadata   : 元数据 JSON 路径。
      samples    : 样本 JSONL 路径。
      destination: 目标档案目录（必须不存在）。
    输出：
      打印冻结后的 manifest JSON。
    异常：
      校验/IO 错误转换为 typer.BadParameter。
    """
    try:
        manifest = create_archive(metadata, samples, destination)
    except (OSError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(json.dumps(manifest, ensure_ascii=False, indent=2))


@app.command()
def text_baseline(dataset: Path, destination: Path) -> None:
    """[SQLi 专用隔离工具] 用规则 v0 对带标签 CSV 文本打分，并保存为离线档案。

    本命令固定以 SQLi 为评估目标（CSV 中 1= sqli），用于历史文本规则基线复现，
    不属于多攻击类型公共闭环；其他攻击类型请使用 campaign/capture/replay 流程。
    参数：
      dataset    : 带标签 CSV 文件（需含 source/text/label 列）。
      destination: 输出档案目录（必须不存在）。
    输出：
      打印评估报告 JSON（含 detection/server 等指标）。
    异常：
      CSV 格式、字段校验或 IO 错误转换为 typer.BadParameter。
    """
    try:
        report = run_text_baseline(dataset, destination)
    except (OSError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(json.dumps(report, ensure_ascii=False, indent=2))


@app.command()
def request_baseline(
    cases: Path,
    destination: Path,
    captures: Path | None = typer.Option(None, help="Optional local gateway capture JSONL"),
) -> None:
    """[SQLi 专用隔离工具] 用规则 v0 对冻结的 HTTP 用例打分，并保存为离线档案。

    本命令固定以 SQLi 为评估目标，用于历史请求规则基线复现，不属于多攻击类型公共闭环。
    参数：
      cases      : HTTP 用例 JSONL 文件路径。
      destination: 输出档案目录（必须不存在）。
      captures   : 可选的本机网关捕获 JSONL；当用例中声明 capture_sha256 时必须提供，
                   用于把捕获到的真实请求体/头与冻结摘要对应起来。
    输出：
      打印评估报告 JSON。
    异常：
      用例格式、捕获缺失/摘要不符或 IO 错误转换为 typer.BadParameter。
    """
    try:
        report = run_request_baseline(cases, destination, captures)
    except (OSError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(json.dumps(report, ensure_ascii=False, indent=2))


@app.command()
def evaluate(samples: Path) -> None:
    """评估离线档案目录。

    参数：
      samples: 已冻结的档案目录（校验 manifest/摘要并生成完整报告）。
    输出：
      打印评估报告 JSON。
    异常：
      OSError/ValueError（含档案校验失败）转换为 typer.BadParameter。
    """
    if not samples.is_dir():
        raise typer.BadParameter("evaluate 需要已冻结的档案目录")
    try:
        report = evaluate_archive(samples)
    except (OSError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(json.dumps(report, ensure_ascii=False, indent=2))


@app.command("migrate-attack-types")
def migrate_attack_types(root: Path = typer.Argument(Path("."), help="仓库根目录"),
                         dry_run: bool = typer.Option(False, "--dry-run", help="只统计不写入"),
                         backup_dir: Path | None = typer.Option(None, help="修改前备份目录")) -> None:
    """为既有实验数据一次性补齐 attack_type/family 字段。"""
    typer.echo(json.dumps(
        migrate_root(root, dry_run=dry_run, backup_dir=backup_dir), ensure_ascii=False, indent=2,
    ))


@app.command()
def mutate_payload(payload: str = typer.Argument(...)) -> None:
    """[SQLi 专用隔离工具] 打印 SQLi payload 的确定性变异变体（每行一个）。

    参数：
      payload: 原始 SQLi payload。
    输出：
      调用 mutate(payload) 的默认算子集合，过滤恒等项、去重排序后逐行输出。
    """
    for variant in mutate(payload):
        typer.echo(variant)


@app.command()
def gt_demo(
    gateway: str = typer.Option("http://127.0.0.1:8080"),
    lab_id: str = typer.Option("sqli-labs"),
    path: str = typer.Option("/Less-1/", help="endpoint path, no query"),
    param: str = typer.Option("id"),
    benign: str = typer.Option("1"),
    payload: str = typer.Option("1' OR 1=1-- "),
    log: str = typer.Option("labs/sqli-labs/gt/general.log"),
    baselines: str = typer.Option("groundtruth/baselines.json"),
) -> None:
    """[SQLi 专用演示] 先发送正常请求再发送注入请求，并打印真值判定结果。

    带默认值的目标、路由、参数、payload 与日志均为 SQLi-Labs 演示默认值，
    仅用于本地演示；其他攻击类型应通过 campaign/profile 流程配置。
    参数：
      gateway  : 检测网关 URL。
      lab_id   : 实验室标识，同时用于 Host 头和 endpoint_key。
      path     : 接口路径（不含查询串）。
      param    : 注入参数名。
      benign   : 正常参数值。
      payload  : 注入 payload。
      log      : 靶场 general log 路径，用于真值提供器读取 SQL。
      baselines: 基线存储 JSON 路径，用于读写接口基线。
    输出：
      打印包含 baseline_request/baseline_sql/attack_request/attack_status/
      ground_truth 的 JSON。
    流程：
      1. 构造 GeneralLogProvider；
      2. 以 GET + param=benign 发基线请求，读取响应头 x-gt-request-id 并登记基线
         （耗时取响应耗时）；
      3. 以 GET + param=payload 发注入请求，用相同 endpoint_key 与耗时调用
         provider.verdict 获取真值；
      4. trust_env=False：避免 Windows 系统代理把 127.0.0.1 的本地请求也代理走。
    """
    provider = GeneralLogProvider(log, baseline_path=baselines)
    key = endpoint_key(lab_id, "GET", path, [param])

    # trust_env=False：否则 Windows 系统代理会把发往 127.0.0.1 的请求也接管。
    with httpx.Client(timeout=30.0, trust_env=False, headers={"host": f"{lab_id}.lab.local"}) as client:
        base = client.get(gateway + path, params={param: benign})
        base_id = base.headers.get("x-gt-request-id", "")
        baseline_sql = provider.capture_baseline(
            key, base_id, observed_duration_ms=base.elapsed.total_seconds() * 1000
        )

        attack = client.get(gateway + path, params={param: payload})
        attack_id = attack.headers.get("x-gt-request-id", "")
        # 把本次注入请求的响应正文交给 provider，用于 error_based / canary 判定。
        if hasattr(provider, "response_lookup"):
            provider.response_lookup = {attack_id: attack.text}.get
        truth = provider.verdict(
            attack_id, key=key, observed_duration_ms=attack.elapsed.total_seconds() * 1000
        )
        truth = confirm_truth(
            truth,
            [{"location": "query", "name": param, "raw": payload, "decoded": payload}],
        )

    typer.echo(
        json.dumps(
            {
                "baseline_request": base_id,
                "baseline_sql": baseline_sql,
                "attack_request": attack_id,
                "attack_status": attack.status_code,
                "ground_truth": asdict(truth),
            },
            ensure_ascii=False,
            indent=2,
        )
    )


@app.command()
def pipeline(
    payloads: str = typer.Option(..., help="payloads JSONL"),
    out: str = typer.Option("dataset/samples/samples.jsonl"),
    gateway: str = typer.Option("http://127.0.0.1:8080"),
    campaign_id: str = typer.Option(..., help="campaign id"),
    lab_id: str = typer.Option("sqli-labs"),
    log: str = typer.Option("labs/sqli-labs/gt/general.log"),
    baselines: str = typer.Option(
        "", help="JSON file with [{method,path,param,benign}, ...]"
    ),
    report: str = typer.Option("reports/latest.json"),
    attack_type: str = typer.Option(
        "sqli", help="攻击类型 ID；默认 sqli 仅作为 SQLi 演示命令的显式默认值"
    ),
) -> None:
    """[SQLi 专用演示] 采集基线、回放 payload、回填真值并计算指标。

    默认使用 GeneralLogProvider（SQLi 真值口径）和 sqli-labs 默认路径，属于
    SQLi 演示命令；attack_type 默认值仅是演示参数默认，运行时会显式传入并与
    样本声明校验，不再在公共运行时隐式回落 SQLi。
    参数：
      payloads   : payload JSONL 文件路径（必填）。
      out        : 回放样本输出 JSONL 路径。
      gateway    : 检测网关 URL。
      campaign_id: campaign 标识（必填）。
      lab_id     : 实验室标识。
      log        : 靶场 general log 路径，用于构造 GeneralLogProvider。
      baselines  : 基线规格 JSON 文件（[{method,path,param,benign}, ...]）；
                   留空表示不额外采集基线。
      report     : 报告输出 JSON 路径。
      attack_type: 显式攻击类型 ID（默认 sqli 为演示默认值）。
    副作用：
      依次写入 out 样本文件、report 报告文件，并按 baselines 发送真实请求。
    输出：
      打印 run_pipeline 返回的完整结果 JSON。
    """
    provider = GeneralLogProvider(log, baseline_path="groundtruth/baselines.json")
    baseline_specs = json.load(open(baselines, encoding="utf-8")) if baselines else []
    try:
        result = orchestrator.run_pipeline(
            payloads,
            out,
            gateway_url=gateway,
            campaign_id=campaign_id,
            lab_id=lab_id,
            attack_type=attack_type,
            provider=provider,
            baselines=baseline_specs,
        )
    except (OSError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    orchestrator.write_report(result, report)
    typer.echo(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    app()
