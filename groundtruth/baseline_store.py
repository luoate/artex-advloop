"""按攻击类型分区的统一基线与文本基线持久化。

基线文件结构（schema_version=2）::

    {
      "schema_version": 2,
      "attack_types": {
        "sqli": {"lab|GET|/x|id": {"request_id": "...", "sqls": ["..."], "duration_ms": 1.0}},
        "xss": {"lab|GET|/x|q": {"text": "<html>normal</html>"}}
      }
    }

SQLi 分区沿用 ``sanitize_baselines`` 的清洗规则；其他攻击类型按端点保存
正常响应正文，供验证器跨重启复用并参与重评估恢复。
"""
from __future__ import annotations

import json
import os
import threading
from typing import Any

from groundtruth.attack_types import normalize_attack_type
from groundtruth.criteria import sanitize_baselines

SCHEMA_VERSION = 2
MAX_BASELINE_TEXT = 200_000

_LOCK = threading.Lock()


def _empty_document() -> dict:
    return {"schema_version": SCHEMA_VERSION, "attack_types": {}}


def _sanitize_text_baselines(data: Any) -> dict[str, dict]:
    """清洗响应基线分区，返回 ``{key: {"text": str}}``。"""
    if not isinstance(data, dict):
        return {}
    cleaned: dict[str, dict] = {}
    for key, value in data.items():
        if not isinstance(key, str) or not key:
            continue
        text = value if isinstance(value, str) else None
        if isinstance(value, dict):
            text = value.get("text")
        if not isinstance(text, str) or not text:
            continue
        cleaned[key] = {"text": text[:MAX_BASELINE_TEXT]}
    return cleaned


class BaselineStore:
    """单攻击类型视图；写入时在锁内合并同一文档的其他分区。"""

    def __init__(self, path: str | None, attack_type: str, *, kind: str = "sql"):
        if kind not in ("sql", "text"):
            raise ValueError(f"未知基线类型: {kind}")
        self.path = str(path or "")
        self.attack_type = normalize_attack_type(attack_type)
        self.kind = kind

    def _read_document(self) -> dict:
        if not self.path or not os.path.exists(self.path):
            return _empty_document()
        with open(self.path, "r", encoding="utf-8") as handle:
            document = json.load(handle)
        if not isinstance(document, dict):
            raise ValueError(f"基线文件不是 JSON 对象: {self.path}")
        if document.get("schema_version") != SCHEMA_VERSION:
            raise ValueError(
                f"基线文件 schema_version 必须为 {SCHEMA_VERSION}: {self.path}"
            )
        partitions = document.get("attack_types")
        if not isinstance(partitions, dict):
            raise ValueError(f"基线文件缺少 attack_types 分区: {self.path}")
        return document

    def _write_document(self, document: dict) -> None:
        if not self.path:
            return
        directory = os.path.dirname(self.path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        tmp = f"{self.path}.tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(document, handle, ensure_ascii=False, indent=2)
        os.replace(tmp, self.path)

    def _clean_stored(self, raw: Any) -> dict:
        if self.kind == "sql":
            return sanitize_baselines(raw)
        return _sanitize_text_baselines(raw)

    def _as_view(self, stored: dict) -> dict:
        if self.kind == "sql":
            return stored
        return {key: value["text"] for key, value in stored.items()}

    def load(self) -> dict:
        """读取本攻击类型分区；清理非法条目并写回。"""
        with _LOCK:
            document = self._read_document()
            raw = document["attack_types"].get(self.attack_type, {})
            stored = self._clean_stored(raw)
            if self.path and raw != stored:
                document["attack_types"][self.attack_type] = stored
                self._write_document(document)
            return self._as_view(stored)

    def save(self, entries: dict, *, merge: bool = True) -> dict:
        """保存本攻击类型分区并返回合并后的内存视图。"""
        with _LOCK:
            document = self._read_document()
            raw = document["attack_types"].get(self.attack_type, {})
            existing = self._clean_stored(raw) if merge else {}
            incoming = self._clean_stored(entries)
            stored = {**existing, **incoming}
            if self.path:
                document["attack_types"][self.attack_type] = stored
                self._write_document(document)
            return self._as_view(stored)


def load_text_baselines(path: str | None, attack_type: str) -> dict[str, str]:
    return BaselineStore(path, attack_type, kind="text").load()


def save_text_baselines(
    path: str | None, attack_type: str, baselines: dict[str, str],
) -> dict[str, str]:
    return BaselineStore(path, attack_type, kind="text").save(baselines)


def migrate_legacy_baselines(path: str, attack_type: str = "sqli") -> int:
    """显式迁移旧的扁平基线文件到 schema_version=2，返回条目数。"""
    with open(path, "r", encoding="utf-8") as handle:
        legacy = json.load(handle)
    if not isinstance(legacy, dict):
        raise ValueError(f"旧基线文件不是 JSON 对象: {path}")
    if legacy.get("schema_version") == SCHEMA_VERSION:
        return len(legacy.get("attack_types", {}).get(attack_type, {}))
    clean = sanitize_baselines(legacy)
    store = BaselineStore(path, attack_type, kind="sql")
    document = {
        "schema_version": SCHEMA_VERSION,
        "attack_types": {store.attack_type: clean},
    }
    with _LOCK:
        store._write_document(document)
    return len(clean)


class TextBaselineMixin:
    """非 SQLi 验证器共享的响应正文基线（内存 + 按攻击类型持久化）。"""

    attack_type = ""
    _MAX_BASELINE_CHARS = MAX_BASELINE_TEXT

    def _init_text_baselines(self, baseline_path: str = "") -> None:
        self.baseline_path = str(baseline_path or "")
        self._baseline_store = BaselineStore(
            self.baseline_path, self.attack_type, kind="text",
        )
        self._baselines: dict[str, str] = self._baseline_store.load()

    def _persist_text_baselines(self) -> None:
        if self.baseline_path:
            self._baselines = self._baseline_store.save(self._baselines)

    def baseline(self, lab_id: str, endpoint: str) -> dict:
        return {"baseline": True} if endpoint in self._baselines else {}

    def has_baseline(self, key: str) -> bool:
        return key in self._baselines

    def baseline_text(self, key: str) -> str:
        return self._baselines.get(key, "")

    def capture_baseline_response(self, key: str, text: str) -> None:
        """登记某端点的正常响应基线（首次写入，避免被后续请求覆盖）。"""
        if key and isinstance(text, str) and text and key not in self._baselines:
            self._baselines[key] = text[:self._MAX_BASELINE_CHARS]
            self._persist_text_baselines()

    def capture_baseline(self, key: str, request_id: str, *, timeout_s: float = 5.0,
                         observed_duration_ms: float | None = None) -> None:
        """兼容 SQL provider 的基线捕获接口；若已有响应正文则登记为基线。"""
        text = ""
        try:
            text = self.response_lookup(request_id) or ""
        except Exception:  # noqa: BLE001 - 读取失败不影响基线采集流程
            text = ""
        if text:
            self.capture_baseline_response(key, text)
        return None

    def _observe_baseline(self, key: str | None, text: str) -> None:
        """把正常请求响应记作端点基线（首次写入并持久化）。"""
        if key and text and key not in self._baselines:
            self._baselines[key] = text[:self._MAX_BASELINE_CHARS]
            self._persist_text_baselines()
