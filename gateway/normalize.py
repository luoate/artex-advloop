from __future__ import annotations

import codecs
import json
import re
from urllib.parse import parse_qsl

from gateway.detector.base import Candidate, NormalizedRequest
from gateway.textnorm import decode_layers, sql_skeleton

INJECTABLE_HEADERS = ("user-agent", "referer", "x-forwarded-for", "cookie")
CHARSET_RE = re.compile(r"charset\s*=\s*\"?([\w.:-]+)")


def _json_strings(node, path: str = ""):
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _json_strings(value, f"{path}.{key}" if path else str(key))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _json_strings(value, f"{path}[{index}]")
    elif isinstance(node, str):
        yield path, node


def _decode_body_text(headers: dict[str, str], body: bytes) -> str:
    """Decode a request body using BOM / declared charset, defaulting to UTF-8.

    Some clients send the whole JSON body as UTF-16 (with or without a BOM).
    The application framework decodes it automatically, so the gateway must
    see the same text or it would inspect garbage and miss the payload.
    """
    if body.startswith(codecs.BOM_UTF8):
        return body.decode("utf-8-sig", errors="replace")
    if body.startswith(codecs.BOM_UTF16_LE) or body.startswith(codecs.BOM_UTF16_BE):
        return body.decode("utf-16", errors="replace")
    content_type = headers.get("content-type", "").lower()
    match = CHARSET_RE.search(content_type)
    if match:
        try:
            return body.decode(match.group(1), errors="replace")
        except LookupError:
            pass
    # BOM-less UTF-16: ASCII-heavy JSON has NUL bytes on one parity only.
    if len(body) >= 4 and len(body) % 2 == 0:
        half = len(body) // 2
        even_nuls = body[0::2].count(0)
        odd_nuls = body[1::2].count(0)
        if even_nuls >= half * 0.3 and odd_nuls == 0:
            return body.decode("utf-16-be", errors="replace")
        if odd_nuls >= half * 0.3 and even_nuls == 0:
            return body.decode("utf-16-le", errors="replace")
    return body.decode("utf-8", errors="replace")


def _body_candidates(headers: dict[str, str], body: bytes) -> list[tuple[str, str, str]]:
    if not body:
        return []

    content_type = headers.get("content-type", "").lower()
    text = _decode_body_text(headers, body)
    found: list[tuple[str, str, str]] = []

    if "application/json" in content_type or text.lstrip().startswith(("{", "[")):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            return found
        for path, value in _json_strings(parsed):
            found.append(("body-json", path, value))
        return found

    if "application/x-www-form-urlencoded" in content_type or "=" in text:
        for name, value in parse_qsl(text, keep_blank_values=True):
            found.append(("body-form", name, value))
    return found


def build_candidates(
    query: dict[str, list[str]],
    headers: dict[str, str],
    body: bytes,
) -> list[Candidate]:
    candidates: list[Candidate] = []

    for name, values in query.items():
        for value in values:
            decoded = decode_layers(value)
            candidates.append(
                Candidate(
                    location="query",
                    name=name,
                    raw=value,
                    decoded=decoded,
                    skeleton=sql_skeleton(decoded),
                )
            )

    for location, name, value in _body_candidates(headers, body):
        decoded = decode_layers(value)
        candidates.append(
            Candidate(
                location=location,
                name=name,
                raw=value,
                decoded=decoded,
                skeleton=sql_skeleton(decoded),
            )
        )

    for header_name in INJECTABLE_HEADERS:
        value = headers.get(header_name)
        if value:
            for part in value.split(";"):
                decoded = decode_layers(part)
                candidates.append(
                    Candidate(
                        location="header",
                        name=header_name,
                        raw=part,
                        decoded=decoded,
                        skeleton=sql_skeleton(decoded),
                    )
                )

    return candidates


def normalize_request(
    *,
    request_id: str,
    campaign_id: str,
    lab_id: str,
    method: str,
    host: str,
    path: str,
    query: dict[str, list[str]],
    headers: dict[str, str],
    body: bytes,
    client_ip: str,
    timestamp: str,
) -> NormalizedRequest:
    lowered_headers = {key.lower(): value for key, value in headers.items()}
    return NormalizedRequest(
        request_id=request_id,
        campaign_id=campaign_id,
        lab_id=lab_id,
        method=method.upper(),
        host=host,
        path=path,
        query=query,
        headers=lowered_headers,
        body=body,
        candidates=build_candidates(query, lowered_headers, body),
        client_ip=client_ip,
        timestamp=timestamp,
    )


def request_hash(req: NormalizedRequest) -> str:
    """Deduplication key: method + path shape + sorted params + candidate skeletons."""
    import hashlib

    param_names = ",".join(sorted(req.query))
    skeletons = "|".join(sorted(candidate.skeleton for candidate in req.candidates))
    payload = f"{req.method} {req.path}?{param_names}#{skeletons}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
