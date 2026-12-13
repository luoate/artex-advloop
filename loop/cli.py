from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

import httpx
import typer

from groundtruth.collector import GeneralLogProvider, endpoint_key
from loop import orchestrator
from loop.archive import create_archive, evaluate_archive
from loop.campaign import CampaignConfig
from loop.mutations import mutate
from loop.request_baseline import run_request_baseline
from loop.text_baseline import run_text_baseline

app = typer.Typer(help="ARTEX adversarial loop toolkit (SQLi)")


@app.command()
def campaign(config: str = typer.Argument(..., help="campaign YAML path")) -> None:
    """Show a campaign's resolved settings."""
    cfg = CampaignConfig.from_yaml(config)
    typer.echo(json.dumps(cfg.__dict__, ensure_ascii=False, indent=2, default=str))


@app.command()
def capture(records: str, out: str) -> None:
    """Extract SQLi payloads from gateway records."""
    typer.echo(json.dumps(orchestrator.capture(records, out), ensure_ascii=False, indent=2))


@app.command()
def replay(
    payloads: str,
    out: str,
    gateway: str = typer.Option("http://127.0.0.1:8080", help="detection gateway URL"),
    campaign_id: str = typer.Option(..., help="campaign id"),
    lab_id: str = typer.Option(..., help="lab id"),
) -> None:
    """Replay captured payloads through the gateway."""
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
    """Seal local sample records and metadata into an evaluation archive."""
    try:
        manifest = create_archive(metadata, samples, destination)
    except (OSError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(json.dumps(manifest, ensure_ascii=False, indent=2))


@app.command()
def text_baseline(dataset: Path, destination: Path) -> None:
    """Score a labeled CSV with rules v0 and save a local evaluation archive."""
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
    """Score frozen HTTP cases with rules v0 and save a local evaluation archive."""
    try:
        report = run_request_baseline(cases, destination, captures)
    except (OSError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(json.dumps(report, ensure_ascii=False, indent=2))


@app.command()
def evaluate(samples: Path) -> None:
    """Evaluate an offline archive directory or a legacy samples JSONL file."""
    try:
        if samples.is_dir():
            report = evaluate_archive(samples)
        else:
            report = orchestrator.evaluate(str(samples))
    except (OSError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(json.dumps(report, ensure_ascii=False, indent=2))


@app.command()
def mutate_payload(payload: str = typer.Argument(...)) -> None:
    """Print deterministic mutation variants of a SQLi payload."""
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
    """Send a benign request then an injection and print the ground-truth verdict."""
    provider = GeneralLogProvider(log, baseline_path=baselines)
    key = endpoint_key(lab_id, "GET", path, [param])

    # trust_env=False: Windows system proxy would otherwise capture 127.0.0.1.
    with httpx.Client(timeout=30.0, trust_env=False, headers={"host": f"{lab_id}.lab.local"}) as client:
        base = client.get(gateway + path, params={param: benign})
        base_id = base.headers.get("x-gt-request-id", "")
        baseline_sql = provider.capture_baseline(
            key, base_id, observed_duration_ms=base.elapsed.total_seconds() * 1000
        )

        attack = client.get(gateway + path, params={param: payload})
        attack_id = attack.headers.get("x-gt-request-id", "")
        truth = provider.verdict(
            attack_id, key=key, observed_duration_ms=attack.elapsed.total_seconds() * 1000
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
) -> None:
    """Capture baselines, replay payloads, attach ground truth, compute metrics."""
    provider = GeneralLogProvider(log, baseline_path="groundtruth/baselines.json")
    baseline_specs = json.load(open(baselines, encoding="utf-8")) if baselines else []
    result = orchestrator.run_pipeline(
        payloads,
        out,
        gateway_url=gateway,
        campaign_id=campaign_id,
        lab_id=lab_id,
        provider=provider,
        baselines=baseline_specs,
    )
    orchestrator.write_report(result, report)
    typer.echo(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    app()
