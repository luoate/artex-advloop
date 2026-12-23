"""Phase 3 真值验证器：路径穿越、文件上传、NoSQL 与 SSTI。"""
from __future__ import annotations

import json
import operator
import os
import re
import threading

from groundtruth.canary_store import CanaryStore
from groundtruth.collector import GroundTruth, decode_response_text
from groundtruth.criteria import confirm_truth, request_candidates
from groundtruth.oast import OastCollector
from groundtruth.side_channel import (
    looks_like_file_upload,
    looks_like_nosql,
    looks_like_path_traversal,
    looks_like_ssti,
)
from groundtruth.truth_verifiers.side_channel import (
    _SideChannelProvider,
    _candidate_values,
)
from groundtruth.xss import extract_markers

_SSTI_EXPR_RE = re.compile(
    r"\{\{(.*?)\}\}|\$\{(.*?)\}|<%=(.*?)%>|#\{(.*?)\}|\*\{(.*?)\}",
    re.DOTALL,
)
_SIMPLE_ARITH_RE = re.compile(r"^\s*(-?\d+)\s*([+\-*/%])\s*(-?\d+)\s*$")
_ARITH_OPS = {
    "+": operator.add,
    "-": operator.sub,
    "*": operator.mul,
    "/": operator.truediv,
    "%": operator.mod,
}
_UPLOAD_FAILURE_MARKERS = (
    "not uploaded",
    "not allowed",
    "please select",
    "already exists",
    "file is not passed",
    "extension is not allowed",
    "does not accept",
)


def template_arithmetic_results(value: str) -> list[str]:
    """从模板表达式候选中提取简单整数运算并计算预期输出。"""
    results: list[str] = []
    for match in _SSTI_EXPR_RE.finditer(value or ""):
        expression = next((group for group in match.groups() if group is not None), "")
        arith = _SIMPLE_ARITH_RE.match(expression)
        if not arith:
            continue
        left, symbol, right = int(arith.group(1)), arith.group(2), int(arith.group(3))
        if symbol == "/" and right == 0:
            continue
        result = _ARITH_OPS[symbol](left, right)
        if isinstance(result, float) and result.is_integer():
            result = int(result)
        text = str(result)
        if text not in results:
            results.append(text)
    return results


class PathTraversalProvider(_SideChannelProvider):
    """路径穿越真值验证器：响应回显共享 canary secret 才确认越权读取。"""

    attack_type = "path_traversal"
    truth_verifier = "file_marker"

    def _evaluate(self, request_id, text, candidates, key, *, oast_collector=None,
                  canary_store=None) -> GroundTruth:
        traversal_candidates = []
        for candidate in candidates or []:
            raw, decoded, name = _candidate_values(candidate)
            value = decoded or raw
            if looks_like_path_traversal(value) or looks_like_path_traversal(raw):
                traversal_candidates.append((value, name))
        if not traversal_candidates:
            self._observe_baseline(key, text)
            return GroundTruth(
                request_id=request_id, success=False, evidence=[], confidence="low",
                attack_type=self.attack_type,
            )
        if self._baseline_same(key, text):
            return GroundTruth(
                request_id=request_id, success=False, evidence=[], confidence="low",
                attack_type=self.attack_type, details={"reason": "same_as_baseline"},
            )
        store = self._store(canary_store)
        if store is not None and text and store.contains_secret(text):
            baseline = self._baselines.get(key or "", "")
            if not baseline or store.secret not in baseline:
                for value, name in traversal_candidates:
                    truth = GroundTruth(
                        request_id=request_id,
                        success=True,
                        evidence=["file_marker"],
                        confidence="high",
                        attack_type=self.attack_type,
                        details={
                            "payload": value,
                            "param": name,
                            "artifact": "canary_secret",
                        },
                    )
                    return confirm_truth(truth, candidates)
        return GroundTruth(
            request_id=request_id, success=False, evidence=[], confidence="low",
            attack_type=self.attack_type, details={"reason": "no_canary_secret"},
        )


class FileUploadProvider(_SideChannelProvider):
    """文件上传真值验证器：带唯一标记的上传响应确认文件成功落地。"""

    attack_type = "file_upload"
    truth_verifier = "upload_marker"

    def _evaluate(self, request_id, text, candidates, key, *, oast_collector=None,
                  canary_store=None) -> GroundTruth:
        upload_candidates = []
        for candidate in candidates or []:
            raw, decoded, name = _candidate_values(candidate)
            value = decoded or raw
            if looks_like_file_upload(value) or looks_like_file_upload(raw):
                upload_candidates.append((value, name))
        if not upload_candidates:
            self._observe_baseline(key, text)
            return GroundTruth(
                request_id=request_id, success=False, evidence=[], confidence="low",
                attack_type=self.attack_type,
            )
        if self._baseline_same(key, text):
            return GroundTruth(
                request_id=request_id, success=False, evidence=[], confidence="low",
                attack_type=self.attack_type, details={"reason": "same_as_baseline"},
            )
        lowered = (text or "").lower()
        baseline = self._baselines.get(key or "", "")
        for value, name in upload_candidates:
            markers = extract_markers(value)
            if not markers:
                continue
            marker = markers[0]
            if marker not in (text or ""):
                continue
            if baseline and marker in baseline:
                continue
            if any(phrase in lowered for phrase in _UPLOAD_FAILURE_MARKERS):
                continue
            truth = GroundTruth(
                request_id=request_id,
                success=True,
                evidence=["upload_marker"],
                confidence="high",
                attack_type=self.attack_type,
                details={
                    "payload": value,
                    "marker": marker,
                    "param": name,
                    "artifact": "uploaded_file",
                },
            )
            return confirm_truth(truth, candidates)
        return GroundTruth(
            request_id=request_id, success=False, evidence=[], confidence="low",
            attack_type=self.attack_type, details={"reason": "no_upload_marker"},
        )


class SstiProvider(_SideChannelProvider):
    """SSTI 真值验证器：响应同时出现唯一标记与模板算术计算结果。"""

    attack_type = "ssti"
    truth_verifier = "template_marker"

    def _evaluate(self, request_id, text, candidates, key, *, oast_collector=None,
                  canary_store=None) -> GroundTruth:
        ssti_candidates = []
        for candidate in candidates or []:
            raw, decoded, name = _candidate_values(candidate)
            value = decoded or raw
            if looks_like_ssti(value) or looks_like_ssti(raw):
                ssti_candidates.append((value, name))
        if not ssti_candidates:
            self._observe_baseline(key, text)
            return GroundTruth(
                request_id=request_id, success=False, evidence=[], confidence="low",
                attack_type=self.attack_type,
            )
        if self._baseline_same(key, text):
            return GroundTruth(
                request_id=request_id, success=False, evidence=[], confidence="low",
                attack_type=self.attack_type, details={"reason": "same_as_baseline"},
            )
        baseline = self._baselines.get(key or "", "")
        for value, name in ssti_candidates:
            expected = template_arithmetic_results(value)
            if not expected or not text:
                continue
            if not all(result in text for result in expected):
                continue
            markers = extract_markers(value)
            marker = markers[0] if markers else ""
            if marker and marker not in text:
                continue
            if not marker and value.strip() in text:
                continue
            if baseline and all(result in baseline for result in expected):
                continue
            truth = GroundTruth(
                request_id=request_id,
                success=True,
                evidence=["template_marker"],
                confidence="high",
                attack_type=self.attack_type,
                details={
                    "payload": value,
                    "marker": marker,
                    "param": name,
                    "expected": expected,
                },
            )
            return confirm_truth(truth, candidates)
        return GroundTruth(
            request_id=request_id, success=False, evidence=[], confidence="low",
            attack_type=self.attack_type, details={"reason": "no_template_eval"},
        )


class JsonlNosqlLog:
    """按 request_id 读取靶场埋点写出的 NoSQL 查询 JSONL 日志。

    每行形如 ``{"request_id": "r-...", "query": "...", "timestamp": "..."}``；
    文件未变化时复用上一次解析结果，变化后按 mtime/size 重新加载。
    """

    def __init__(self, path: str):
        self.path = str(path or "")
        self._stamp: tuple[int, int] | None = None
        self._queries: dict[str, list[str]] = {}
        self._lock = threading.Lock()

    def _load(self) -> dict[str, list[str]]:
        if not self.path:
            return {}
        try:
            stat = os.stat(self.path)
        except OSError:
            self._stamp = None
            self._queries = {}
            return {}
        stamp = (stat.st_mtime_ns, stat.st_size)
        if stamp == self._stamp:
            return self._queries
        queries: dict[str, list[str]] = {}
        try:
            with open(self.path, "r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        row = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(row, dict):
                        continue
                    request_id = row.get("request_id")
                    query = row.get("query")
                    if not isinstance(request_id, str) or not isinstance(query, str):
                        continue
                    if request_id.strip() and query.strip():
                        queries.setdefault(request_id, []).append(query)
        except OSError:
            return self._queries
        self._stamp = stamp
        self._queries = queries
        return queries

    def lookup(self, request_id: str) -> list[str]:
        with self._lock:
            return list(self._load().get(request_id, []))


class NosqlProvider(_SideChannelProvider):
    """NoSQL 注入真值验证器：服务端查询日志出现本次注入的操作符/JS 谓词。"""

    attack_type = "nosql"
    truth_verifier = "nosql_log"

    def __init__(
        self,
        response_lookup=None,
        candidates_lookup=None,
        *,
        baseline_path: str = "",
        query_lookup=None,
        query_log_path: str = "",
        oast_collector: OastCollector | None = None,
        canary_store: CanaryStore | None = None,
    ):
        super().__init__(
            response_lookup=response_lookup,
            candidates_lookup=candidates_lookup,
            baseline_path=baseline_path,
            oast_collector=oast_collector,
            canary_store=canary_store,
        )
        if query_lookup is None and query_log_path:
            query_lookup = JsonlNosqlLog(query_log_path).lookup
        self.query_lookup = query_lookup or (lambda request_id: [])

    def _evaluate(self, request_id, text, candidates, key, *, oast_collector=None,
                  canary_store=None) -> GroundTruth:
        nosql_candidates = []
        for candidate in candidates or []:
            raw, decoded, name = _candidate_values(candidate)
            value = decoded or raw
            if looks_like_nosql(value) or looks_like_nosql(name):
                nosql_candidates.append((value, name))
        if not nosql_candidates:
            self._observe_baseline(key, text)
            return GroundTruth(
                request_id=request_id, success=False, evidence=[], confidence="low",
                attack_type=self.attack_type,
            )
        try:
            queries = list(self.query_lookup(request_id) or [])
        except Exception:  # noqa: BLE001
            queries = []
        for value, name in nosql_candidates:
            needles = [value.strip().lower()]
            # JSON 操作符载荷（如 {"$ne":null}）在查询日志中通常被包装为
            # {"userName":{"$ne":null}}，同时用操作符本身作为检索片段。
            needles.extend(token.lower() for token in re.findall(r"\$[A-Za-z_]+", value))
            needles = [needle for needle in dict.fromkeys(needles) if needle]
            if not needles:
                continue
            for query in queries:
                lowered_query = str(query).lower()
                if any(needle in lowered_query for needle in needles):
                    truth = GroundTruth(
                        request_id=request_id,
                        success=True,
                        evidence=["nosql_log"],
                        confidence="high",
                        attack_type=self.attack_type,
                        queries=[str(query)],
                        details={
                            "payload": value,
                            "param": name,
                            "query": str(query)[:500],
                        },
                    )
                    return confirm_truth(truth, candidates)
        return GroundTruth(
            request_id=request_id, success=False, evidence=[], confidence="low",
            attack_type=self.attack_type, details={"reason": "no_nosql_log"},
        )


PathTraversalFileMarkerProvider = PathTraversalProvider
FileUploadMarkerProvider = FileUploadProvider
TemplateMarkerProvider = SstiProvider
NosqlLogProvider = NosqlProvider