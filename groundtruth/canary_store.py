"""Canary 文件与命令日志存储。

靶场容器挂载共享目录 `/gt-canary`（宿主 `labs/<lab>/gt/canary`）：
- 命令注入载荷向该目录写入带 gt_<nonce> 标记的文件或向 commands.jsonl 追加记录；
- XXE/SSRF(file://) 读取目录中的 `secret.txt`，响应回显 secret 即确认文件读取。
"""
from __future__ import annotations

import json
import os
import re
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

SECRET_FILE = "secret.txt"
COMMAND_LOG = "commands.jsonl"


class CanaryStore:
    """单个靶场共享 canary 目录的读写与查询封装。"""

    def __init__(self, directory: str | os.PathLike, *, lab_id: str = "default"):
        self.directory = Path(directory)
        self.lab_id = lab_id
        self._lock = threading.RLock()
        self._secret: str | None = None

    def ensure(self) -> "CanaryStore":
        """创建 canary 目录并确保 secret 文件存在。"""
        with self._lock:
            self.directory.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(self.directory, 0o777)
            except OSError:
                pass
            secret_path = self.directory / SECRET_FILE
            if not secret_path.exists():
                marker = f"GT_CANARY_{self.lab_id}_{uuid.uuid4().hex[:12]}"
                secret_path.write_text(marker + "\n", encoding="utf-8")
                try:
                    os.chmod(secret_path, 0o644)
                except OSError:
                    pass
            return self

    @property
    def secret_path(self) -> Path:
        return self.directory / SECRET_FILE

    @property
    def secret(self) -> str:
        """返回 canary 文件中的唯一秘密标记（首次读取时创建文件）。"""
        with self._lock:
            if self._secret:
                return self._secret
            self.ensure()
            try:
                self._secret = self.secret_path.read_text(encoding="utf-8").strip()
            except OSError:
                self._secret = ""
            return self._secret

    def contains_secret(self, text: str) -> bool:
        """判断响应正文是否包含 canary secret。"""
        secret = self.secret
        return bool(secret and isinstance(text, str) and secret in text)

    def record_command(self, command: str, *, token: str = "", request_id: str = "",
                       timestamp: str | None = None) -> dict:
        """向 commands.jsonl 追加一条命令审计记录。"""
        self.ensure()
        rec = {
            "timestamp": timestamp or datetime.now(timezone.utc).isoformat(),
            "request_id": request_id,
            "token": token,
            "command": command,
        }
        with self._lock:
            with (self.directory / COMMAND_LOG).open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(rec, ensure_ascii=False) + "\n")
        return rec

    def write_token(self, token: str, content: str = "") -> Path:
        """在 canary 目录中写入带 token 的文件（测试/埋点辅助）。"""
        self.ensure()
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", token) or "token"
        path = self.directory / safe
        path.write_text((content or token) + "\n", encoding="utf-8")
        return path

    def find_token(self, token: str) -> list[dict]:
        """扫描 canary 目录与命令日志，查找包含指定 token 的文件/记录。"""
        if not token:
            return []
        pattern = re.compile(r"(?<![A-Za-z0-9_])" + re.escape(token) + r"(?![A-Za-z0-9_])")
        matches: list[dict] = []
        if not self.directory.is_dir():
            return matches
        for path in sorted(self.directory.rglob("*")):
            if not path.is_file() or path.name == SECRET_FILE:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if token in path.name or pattern.search(text):
                try:
                    stat = path.stat()
                except OSError:
                    stat = None
                matches.append({
                    "artifact": "canary_file",
                    "path": str(path),
                    "name": path.name,
                    "size": getattr(stat, "st_size", 0),
                    "mtime": getattr(stat, "st_mtime", 0),
                    "source": "command_log" if path.name == COMMAND_LOG else "canary_file",
                })
        return matches

    def find_tokens(self, tokens: list[str]) -> tuple[str, list[dict]]:
        """按候选 token 顺序查找，返回第一个命中的 token 及其证据列表。"""
        for token in tokens or []:
            matches = self.find_token(token)
            if matches:
                return token, matches
        return "", []
