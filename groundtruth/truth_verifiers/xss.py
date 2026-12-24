"""XSS 真值验证器：响应未转义反射 + 基线对比。

核心口径（与设计文档一致）：
- 只接受与本次请求 payload 绑定的可执行反射，不以响应变长、出现 ``<script>``
  关键字或普通回显判成功；
- 支持 ``gt_<nonce>`` 唯一标记：标记必须与可执行 HTML/JS 上下文（脚本标签、
  事件属性、伪协议或危险标签）同时未转义地出现在响应中；
- 与同端点基线响应对比：基线中已存在的内容、或与基线完全相同的响应不算成功；
- 载荷被 HTML 实体转义或过滤时判失败。
"""
from __future__ import annotations

from groundtruth.baseline_store import TextBaselineMixin
from groundtruth.collector import GroundTruth, decode_response_text
from groundtruth.criteria import confirm_truth, request_candidates
from groundtruth.xss import (
    extract_markers,
    is_executable_reflection,
    looks_like_xss,
)


def _candidate_values(candidate) -> tuple[str, str, str]:
    """返回候选的 (raw, decoded, name)，兼容数据类与字典候选。"""
    if isinstance(candidate, dict):
        raw = str(candidate.get("raw") or "")
        decoded = str(candidate.get("decoded") or "")
        name = str(candidate.get("name") or candidate.get("param") or "")
    else:
        raw = str(getattr(candidate, "raw", "") or "")
        decoded = str(getattr(candidate, "decoded", "") or "")
        name = str(getattr(candidate, "name", "") or "")
    return raw, decoded, name


class XssReflectionProvider(TextBaselineMixin):
    """反射型 XSS 真值提供器（与 GroundTruthProvider 协议兼容）。"""

    attack_type = "xss"

    def __init__(self, response_lookup=None, candidates_lookup=None, *, baseline_path: str = "",
                 url_lookup=None, dom_renderer=None):
        self.response_lookup = response_lookup or (lambda request_id: "")
        self.candidates_lookup = candidates_lookup or (lambda request_id: [])
        self._init_text_baselines(baseline_path)
        self.url_lookup = url_lookup or (lambda request_id: "")
        self.dom_renderer = dom_renderer
        self.settled = False

    # ---- 兼容 GroundTruthProvider 的辅助接口 ----
    def settle(self) -> dict:
        self.settled = True
        return {}

    def peek_sql(self, request_id: str, *, timeout_s: float = 2.0) -> list[str]:
        return []

    def _evaluate(self, request_id: str, text: str, candidates: list,
                  key: str | None) -> GroundTruth:
        """用本次请求候选与响应正文做 XSS 反射判定。"""
        xss_candidates = []
        for candidate in candidates or []:
            raw, decoded, name = _candidate_values(candidate)
            value = decoded or raw
            if looks_like_xss(value):
                xss_candidates.append((value, name))

        if not xss_candidates:
            self._observe_baseline(key, text)
            return GroundTruth(
                request_id=request_id, success=False, evidence=[], confidence="low",
                attack_type="xss",
            )

        baseline = self._baselines.get(key or "", "")
        if baseline and text and text == baseline:
            # 响应与基线完全相同：没有发生新的反射。
            return GroundTruth(
                request_id=request_id, success=False, evidence=[], confidence="low",
                attack_type="xss", details={"reason": "same_as_baseline"},
            )

        for value, name in xss_candidates:
            markers = extract_markers(value)
            if baseline and (
                value.strip() in baseline
                or (markers and markers[0] in baseline)
            ):
                # 基线正常响应里本来就有该内容，不能算本次注入成果。
                continue
            success, context = is_executable_reflection(value, text)
            if not success:
                continue
            details = {
                "payload": value,
                "marker": markers[0] if markers else "",
                "context": context,
                "param": name,
            }
            truth = GroundTruth(
                request_id=request_id,
                success=True,
                evidence=["xss_reflected"],
                confidence="high",
                attack_type="xss",
                details=details,
            )
            return confirm_truth(truth, candidates) if candidates else truth

        return GroundTruth(
            request_id=request_id, success=False, evidence=[], confidence="low",
            attack_type="xss", details={"reason": "not_reflected_executable"},
        )

    def verdict(
        self,
        request_id: str,
        timeout_s: float = 5.0,
        *,
        key: str | None = None,
        observed_duration_ms: float | None = None,
        payload_candidates: list | None = None,
    ) -> GroundTruth:
        """返回该请求的 XSS 真值判定。"""
        candidates = payload_candidates
        if candidates is None:
            try:
                candidates = self.candidates_lookup(request_id) or []
            except Exception:  # noqa: BLE001
                candidates = []
        try:
            text = self.response_lookup(request_id) or ""
        except Exception:  # noqa: BLE001
            text = ""
        truth = self._evaluate(request_id, text, list(candidates), key)
        if not truth.success:
            truth = self._evaluate_rendered(request_id, list(candidates), key) or truth
        return truth

    def _evaluate_rendered(self, request_id, candidates, key):
        """在客户端渲染型靶场（如 Angular SPA）中基于真实 DOM 复验 XSS 反射。"""
        try:
            url = self.url_lookup(request_id) or ""
        except Exception:  # noqa: BLE001
            url = ""
        if not url:
            return None
        renderer = self.dom_renderer
        if renderer is None:
            from groundtruth import browser
            selector = str(getattr(self, "dom_selector", "") or "#searchValue")
            renderer = lambda target: browser.render_dom_html(target, selector=selector)
        try:
            result = renderer(url)
        except Exception:  # noqa: BLE001
            return None
        if not isinstance(result, dict) or not result.get("ok"):
            return None
        html = str(result.get("html") or "")
        if not html:
            return None
        # 仅刷新响应用于判定；渲染后的 DOM 不再与原始 HTTP 基线做相等比较。
        saved = self._baselines.pop(key or "", None)
        try:
            rendered = self._evaluate(request_id, html, candidates, None)
        finally:
            if saved is not None:
                self._baselines[key or ""] = saved
        if rendered.success:
            details = dict(rendered.details or {})
            details["render"] = "dom"
            rendered.details = details
        return rendered

    def verify(self, record: dict, observations: dict | None = None) -> GroundTruth:
        """TruthVerifier 风格入口：直接对一条网关记录给出真值判定。"""
        observations = observations if isinstance(observations, dict) else {}
        request_id = str(record.get("request_id") or "")
        text = observations.get("response_text")
        if not isinstance(text, str):
            text = decode_response_text(record.get("response"))
        candidates = observations.get("candidates")
        if not isinstance(candidates, list):
            candidates = request_candidates(record)
        return self._evaluate(request_id, text, candidates, observations.get("key"))


# 与 AttackTypeSpec.truth_verifier=response_reflection 对应的别名。
ResponseReflectionProvider = XssReflectionProvider
