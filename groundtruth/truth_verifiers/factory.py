"""按 ``truth_verifier`` 构建真值提供器的工厂注册表。

所有攻击类型通过 ``groundtruth.attack_types`` 声明的 ``truth_verifier`` 关键字
注册构造器，调用方不再维护 if/elif 链。
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from groundtruth.attack_types import (
    DEFAULT_ATTACK_TYPE,
    get_attack_type,
    normalize_attack_type,
)
from groundtruth.canary_store import CanaryStore
from groundtruth.collector import (
    CompositeLogProvider,
    GeneralLogProvider,
    JsonlQueryLogProvider,
    PostgresLogProvider,
)
from groundtruth.oast import get_oast_collector
from groundtruth.truth_verifiers.csrf import CsrfStateChangeProvider
from groundtruth.truth_verifiers.phase3 import (
    FileUploadProvider,
    NosqlProvider,
    PathTraversalProvider,
    SstiProvider,
)
from groundtruth.truth_verifiers.redirect import OpenRedirectProvider
from groundtruth.truth_verifiers.side_channel import (
    CommandInjectionProvider,
    SsrfProvider,
    XxeProvider,
)
from groundtruth.truth_verifiers.xss import XssReflectionProvider


@dataclass(frozen=True)
class TruthProviderContext:
    attack_type: str
    lab_id: str
    profile: dict
    baseline_file: str
    root: Path
    default_log: str
    verifier: str
    truth: dict
    configured_log: str


Builder = Callable[[TruthProviderContext], Any]

_REGISTRY: dict[str, Builder] = {}


def register_truth_verifier(name: str) -> Callable[[Builder], Builder]:
    def decorator(builder: Builder) -> Builder:
        _REGISTRY[name] = builder
        return builder
    return decorator


def registered_truth_verifiers() -> tuple[str, ...]:
    return tuple(sorted(_REGISTRY))


def _canary_store(ctx: TruthProviderContext) -> CanaryStore:
    return CanaryStore(ctx.root / "labs" / ctx.lab_id / "gt" / "canary", lab_id=ctx.lab_id)


@register_truth_verifier("sql_log")
def _build_sql(ctx: TruthProviderContext):
    truth = ctx.truth
    truth_kind = str(truth.get("kind") or "")
    configured = ctx.configured_log
    if truth_kind == "jsonl_query_log":
        return JsonlQueryLogProvider(
            str(ctx.root / configured), baseline_path=ctx.baseline_file,
        )
    if truth_kind == "postgres_log":
        return PostgresLogProvider(
            str(ctx.root / configured), baseline_path=ctx.baseline_file,
        )
    truth_log = os.getenv("GT_LOG_PATH") or configured
    if truth_kind == "composite_log":
        jsonl_paths = truth.get("jsonl_paths") or ["labs/bwapp/gt/sqlite.jsonl"]
        return CompositeLogProvider(
            str(ctx.root / truth_log),
            jsonl_log_paths=[str(ctx.root / path) for path in jsonl_paths],
            baseline_path=ctx.baseline_file,
        )
    return GeneralLogProvider(str(ctx.root / truth_log), baseline_path=ctx.baseline_file)


@register_truth_verifier("response_reflection")
def _build_xss(ctx: TruthProviderContext):
    return XssReflectionProvider(baseline_path=ctx.baseline_file)


@register_truth_verifier("command_log")
def _build_command(ctx: TruthProviderContext):
    return CommandInjectionProvider(
        baseline_path=ctx.baseline_file,
        canary_store=_canary_store(ctx),
        oast_collector=get_oast_collector(),
    )


@register_truth_verifier("oast_callback")
def _build_ssrf(ctx: TruthProviderContext):
    return SsrfProvider(
        baseline_path=ctx.baseline_file,
        canary_store=_canary_store(ctx),
        oast_collector=get_oast_collector(),
    )


@register_truth_verifier("file_or_oast")
def _build_xxe(ctx: TruthProviderContext):
    return XxeProvider(
        baseline_path=ctx.baseline_file,
        canary_store=_canary_store(ctx),
        oast_collector=get_oast_collector(),
    )


@register_truth_verifier("file_marker")
def _build_path_traversal(ctx: TruthProviderContext):
    return PathTraversalProvider(
        baseline_path=ctx.baseline_file, canary_store=_canary_store(ctx),
    )


@register_truth_verifier("upload_marker")
def _build_file_upload(ctx: TruthProviderContext):
    return FileUploadProvider(baseline_path=ctx.baseline_file)


@register_truth_verifier("template_marker")
def _build_ssti(ctx: TruthProviderContext):
    return SstiProvider(baseline_path=ctx.baseline_file)


@register_truth_verifier("nosql_log")
def _build_nosql(ctx: TruthProviderContext):
    log_path = Path(ctx.configured_log)
    if not log_path.is_absolute():
        log_path = ctx.root / log_path
    return NosqlProvider(baseline_path=ctx.baseline_file, query_log_path=str(log_path))


@register_truth_verifier("redirect_location")
def _build_open_redirect(ctx: TruthProviderContext):
    return OpenRedirectProvider(
        baseline_path=ctx.baseline_file,
        allowed_hosts=ctx.profile.get("allowed_hosts") or [],
    )


@register_truth_verifier("state_change")
def _build_csrf(ctx: TruthProviderContext):
    return CsrfStateChangeProvider(
        baseline_path=ctx.baseline_file,
        state_verification=ctx.profile.get("state_verification") or {},
    )


def create_truth_provider(
    lab_id: str,
    profile: dict,
    baseline_file: str,
    *,
    attack_type: str | None = None,
    root: str | Path,
    default_log: str,
):
    """根据攻击类型与靶场清单的 ``truth_verifier`` 创建真值提供器。"""
    kind = normalize_attack_type(
        attack_type or profile.get("attack_type") or DEFAULT_ATTACK_TYPE,
    )
    spec = get_attack_type(kind)
    declared = str(profile.get("truth_verifier") or "").strip()
    verifier = declared if declared in _REGISTRY else spec.truth_verifier
    builder = _REGISTRY.get(verifier)
    if builder is None:
        raise ValueError(f"未注册的 truth_verifier: {verifier} ({kind})")
    truth = profile.get("truth") if isinstance(profile.get("truth"), dict) else {}
    configured_log = truth.get("path") or profile.get("truth_log") or default_log
    ctx = TruthProviderContext(
        attack_type=kind,
        lab_id=lab_id,
        profile=profile,
        baseline_file=baseline_file,
        root=Path(root),
        default_log=default_log,
        verifier=verifier,
        truth=truth,
        configured_log=str(configured_log or ""),
    )
    return builder(ctx)
