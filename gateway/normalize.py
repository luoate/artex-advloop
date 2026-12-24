# 请求归一化模块：把 FastAPI/Starlette 收到的原始 HTTP 请求转换为
# 与框架无关的 ``NormalizedRequest``，并从中提取所有可能携带载荷的候选文本。
# 在系统中的位置：proxy.py 在转发前调用 ``normalize_request``，随后检测器
# （规则或模型）基于 ``req.candidates`` 进行判定。
# 主要职责：
#   1. 解码请求体（支持 BOM/声明字符集/无 BOM 的 UTF-16）避免检测乱码；
#   2. 从 query、JSON 体、表单体和常见可注入请求头中提取候选项；
#   3. 对每个候选值做多层 URL 解码并生成 SQL 结构骨架；
#   4. 提供请求去重哈希。
from __future__ import annotations

import base64
import codecs
import json
import re
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from gateway.detector.base import Candidate, NormalizedRequest
from gateway.textnorm import decode_layers, sql_skeleton

# 允许作为 SQL 注入载体的请求头白名单（小写键名）。
# 只检查这些头可减少误报并控制检测开销；cookie 常被用于存储会话参数，
# x-forwarded-for 等代理头可能被记录到数据库日志中形成二次注入。
INJECTABLE_HEADERS = ("user-agent", "referer", "x-forwarded-for", "cookie")
# 从 Content-Type 中提取 charset 参数的正则，允许值两侧带引号。
CHARSET_RE = re.compile(r"charset\s*=\s*\"?([\w.:-]+)")


def _json_strings(node, path: str = ""):
    """递归遍历已解析的 JSON 结构，产出所有字符串叶子及其路径。

    参数：
        node: json.loads 得到的任意 JSON 节点（dict/list/str/数字/布尔/null）。
        path: 当前节点在 JSON 中的路径表示，如 ``user.name``、``items[0].id``。

    生成器产出：
        ``(path, value)`` 二元组，仅针对字符串类型的叶子值；NoSQL 操作符键
        （以 ``$`` 开头）也会作为候选值产出，便于检测 JSON 操作符注入。
    """
    if isinstance(node, dict):
        # 字典：为每个子节点拼接 ".key"（顶层不加前导点）。
        for key, value in node.items():
            child_path = f"{path}.{key}" if path else str(key)
            if isinstance(key, str) and re.fullmatch(r"\$[A-Za-z_][A-Za-z0-9_]*", key):
                yield child_path, key
            yield from _json_strings(value, child_path)
    elif isinstance(node, list):
        # 列表：用 "[index]" 标识数组元素位置。
        for index, value in enumerate(node):
            yield from _json_strings(value, f"{path}[{index}]")
    elif isinstance(node, str):
        yield path, node


_JSON_OPERATOR_KEY_RE = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*")


class _JsonWireParser:
    """在已校验的 JSON 文本上按 ``_json_strings`` 相同顺序提取原始字符串 token。

    解析结果用于保留 JSON 转义（例如 ``\\u0027``）的线上原始形态；每个条目为
    ``(路径, 解码后的值, 原始 token 内容)``。解析失败或与 ``json.loads`` 结果
    不一致时调用方会退化为 ``wire=raw``，不影响检测行为。
    """

    def __init__(self, text: str):
        self.text = text
        self.length = len(text)

    def _skip_ws(self, index: int) -> int:
        while index < self.length and self.text[index] in " \t\r\n":
            index += 1
        return index

    def _string_token(self, index: int) -> tuple[str, int]:
        cursor = index + 1
        while cursor < self.length:
            char = self.text[cursor]
            if char == "\\":
                cursor += 2
                continue
            if char == '"':
                return self.text[index + 1:cursor], cursor + 1
            cursor += 1
        raise ValueError("JSON 字符串未闭合")

    @staticmethod
    def _decode_token(raw: str) -> str:
        value = json.loads(f'"{raw}"')
        if not isinstance(value, str):
            raise ValueError("JSON 字符串 token 解析失败")
        return value

    def parse(self) -> list[tuple[str, str, str]]:
        entries, _index = self._value(0, "")
        return entries

    def _value(self, index: int, path: str) -> tuple[list[tuple[str, str, str]], int]:
        index = self._skip_ws(index)
        if index >= self.length:
            raise ValueError("JSON 值缺失")
        char = self.text[index]
        if char == "{":
            return self._object(index + 1, path)
        if char == "[":
            return self._array(index + 1, path)
        if char == '"':
            raw, cursor = self._string_token(index)
            return [(path, self._decode_token(raw), raw)], cursor
        while index < self.length and self.text[index] not in ",]} \t\r\n":
            index += 1
        return [], index

    def _object(self, index: int, path: str) -> tuple[list[tuple[str, str, str]], int]:
        entries: list[tuple[str, str, str]] = []
        index = self._skip_ws(index)
        if index < self.length and self.text[index] == "}":
            return entries, index + 1
        while index < self.length:
            index = self._skip_ws(index)
            if index >= self.length or self.text[index] != '"':
                raise ValueError("JSON 对象键缺失")
            raw_key, index = self._string_token(index)
            key = self._decode_token(raw_key)
            child_path = f"{path}.{key}" if path else key
            if _JSON_OPERATOR_KEY_RE.fullmatch(key):
                entries.append((child_path, key, raw_key))
            index = self._skip_ws(index)
            if index >= self.length or self.text[index] != ":":
                raise ValueError("JSON 对象缺少冒号")
            value_entries, index = self._value(index + 1, child_path)
            entries.extend(value_entries)
            index = self._skip_ws(index)
            if index >= self.length:
                raise ValueError("JSON 对象未闭合")
            if self.text[index] == ",":
                index += 1
                continue
            if self.text[index] == "}":
                return entries, index + 1
            raise ValueError("JSON 对象分隔符非法")
        raise ValueError("JSON 对象未闭合")

    def _array(self, index: int, path: str) -> tuple[list[tuple[str, str, str]], int]:
        entries: list[tuple[str, str, str]] = []
        index = self._skip_ws(index)
        if index < self.length and self.text[index] == "]":
            return entries, index + 1
        position = 0
        while index < self.length:
            value_entries, index = self._value(index, f"{path}[{position}]")
            entries.extend(value_entries)
            position += 1
            index = self._skip_ws(index)
            if index >= self.length:
                raise ValueError("JSON 数组未闭合")
            if self.text[index] == ",":
                index += 1
                continue
            if self.text[index] == "]":
                return entries, index + 1
            raise ValueError("JSON 数组分隔符非法")
        raise ValueError("JSON 数组未闭合")


def _query_wire_values(query_raw: str) -> dict[str, list[str]]:
    """从原始 query 串提取每个参数未解码的线上值列表（保留 ``%xx`` 与 ``+``）。"""
    wires: dict[str, list[str]] = {}
    for part in (query_raw or "").split("&"):
        if not part:
            continue
        raw_name, separator, raw_value = part.partition("=")
        name = unquote_plus(raw_name)
        wires.setdefault(name, []).append(raw_value if separator else "")
    return wires


def _form_wire_values(text: str) -> list[str]:
    """返回表单体各字段未解码的线上值，顺序与 ``parse_qsl`` 结果一致。"""
    wires: list[str] = []
    for part in text.split("&"):
        if not part:
            continue
        _name, separator, value = part.partition("=")
        wires.append(value if separator else "")
    return wires


def decode_body_text(headers: dict[str, str], body: bytes) -> str:
    """根据 BOM / 声明的 charset 解码请求体，默认使用 UTF-8。

    部分客户端会把整个 JSON 请求体以 UTF-16 编码发送（带或不带 BOM）。
    应用框架会自动解码它，因此网关必须看到相同的文本，否则会检查到乱码并漏掉载荷；
    同时统一转成文本后也能把 UTF-16 中的字符正确送入后续 URL 解码与规则匹配。

    解码优先级：
        1. UTF-8 BOM -> utf-8-sig；
        2. UTF-16 LE/BE BOM -> utf-16（BOM 会自动决定字节序）；
        3. Content-Type 中声明的 charset（非法/未知编码名则忽略并继续）；
        4. 无 BOM 的 UTF-16 启发式判断（按奇偶字节 NUL 占比）；
        5. 兜底 UTF-8。

    参数：
        headers: 已转为小写键名的请求头字典。
        body: 原始请求体字节串；空串也会正常返回空字符串。

    返回：
        解码后的文本；所有解码步骤均使用 errors="replace" 以避免非法字节抛异常。
    """
    # 先检查 BOM，BOM 比 Content-Type 中的 charset 更具决定性。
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
            # 未知编码名（LookupError）时忽略该声明，走后续探测逻辑。
            pass
    # 无 BOM 的 UTF-16：以 ASCII 为主的 JSON 只会在其中一个字节奇偶位上出现 NUL 字节。
    if len(body) >= 4 and len(body) % 2 == 0:
        half = len(body) // 2
        # 分别统计偶数位与奇数位上的 NUL 字节数量。
        even_nuls = body[0::2].count(0)
        odd_nuls = body[1::2].count(0)
        # 偶数位大量为 NUL（>=30%）且奇数位无 NUL => 大端序。
        if even_nuls >= half * 0.3 and odd_nuls == 0:
            return body.decode("utf-16-be", errors="replace")
        # 奇数位大量为 NUL 且偶数位无 NUL => 小端序。
        if odd_nuls >= half * 0.3 and even_nuls == 0:
            return body.decode("utf-16-le", errors="replace")
    return body.decode("utf-8", errors="replace")


_BOUNDARY_RE = re.compile(r'boundary\s*=\s*"?([^";]+)"?', re.IGNORECASE)
_DISPOSITION_NAME_RE = re.compile(r'\bname="([^"]*)"', re.IGNORECASE)
_DISPOSITION_FILENAME_RE = re.compile(r'\bfilename="([^"]*)"', re.IGNORECASE)


def _multipart_candidates(content_type: str, text: str) -> list[tuple[str, str, str]]:
    """解析 multipart/form-data，返回文件字段与普通字段候选。

    文件字段以 ``file-upload`` 位置产出，候选值组合文件名、分片 Content-Type
    与文件内容，供上传规则与真值标记绑定共同使用。
    """
    match = _BOUNDARY_RE.search(content_type or "")
    if not match:
        return []
    boundary = match.group(1).strip()
    if not boundary:
        return []
    delimiter = "--" + boundary
    found: list[tuple[str, str, str]] = []
    for raw_part in text.split(delimiter):
        part = raw_part.strip("\r\n")
        if not part or part == "--":
            continue
        if "\r\n\r\n" in part:
            header_text, content = part.split("\r\n\r\n", 1)
        elif "\n\n" in part:
            header_text, content = part.split("\n\n", 1)
        else:
            continue
        part_headers: dict[str, str] = {}
        for line in header_text.splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                part_headers[key.strip().lower()] = value.strip()
        disposition = part_headers.get("content-disposition", "")
        name_match = _DISPOSITION_NAME_RE.search(disposition)
        if not name_match:
            continue
        name = name_match.group(1)
        filename_match = _DISPOSITION_FILENAME_RE.search(disposition)
        if filename_match is not None:
            segments = [filename_match.group(1)]
            part_type = part_headers.get("content-type", "").strip()
            if part_type:
                segments.append(f"content-type: {part_type}")
            segments.append(content.rstrip("\r\n"))
            found.append(("file-upload", name, "\n".join(segments)))
        else:
            found.append(("body-form", name, content.rstrip("\r\n")))
    return found


def _body_candidates(headers: dict[str, str], body: bytes) -> list[tuple[str, str, str, str]]:
    """从请求体中提取候选文本，返回 ``(location, name, value, wire)`` 列表。

    支持两类请求体：
        - JSON（Content-Type 含 application/json，或文本去除前导空白后以 ``{``/``[`` 开头）：
          递归收集所有字符串叶子，location 为 ``"body-json"``，name 为 JSON 路径；
        - 表单（Content-Type 含 application/x-www-form-urlencoded，或文本含 ``=``）：
          按查询字符串规则解析键值对，location 为 ``"body-form"``，name 为字段名。

    ``wire`` 保存未解码的线上原始值（表单 ``%xx``、JSON 转义等），无法还原时等于
    ``value``。JSON 解析失败时返回空列表（不会退化为表单解析，避免把 JSON 文本
    误当作表单导致噪声）。
    """
    if not body:
        return []

    raw_content_type = headers.get("content-type", "")
    content_type = raw_content_type.lower()
    text = decode_body_text(headers, body)
    found: list[tuple[str, str, str, str]] = []

    # multipart/form-data：提取文件与普通表单字段，必须在 JSON/表单启发式之前判断。
    # boundary 大小写敏感，必须使用原始 Content-Type 解析。
    if "multipart/form-data" in content_type:
        multipart = _multipart_candidates(raw_content_type, text)
        if multipart:
            return [(location, name, value, value) for location, name, value in multipart]

    # JSON 体：优先看 Content-Type；若缺失则根据首字符启发式判断。
    if "application/json" in content_type or text.lstrip().startswith(("{", "[")):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            # 非法 JSON 时不产出候选，直接返回（已收集的候选在此分支前为空）。
            return found
        parsed_items = list(_json_strings(parsed))
        try:
            wire_items = _JsonWireParser(text).parse()
        except ValueError:
            wire_items = []
        # 只有原始 token 与 json.loads 结果逐项一致时才采用 wire，保持候选值口径不变。
        if (
            len(wire_items) == len(parsed_items)
            and all(
                wire_path == parsed_path and wire_value == parsed_value
                for (wire_path, wire_value, _wire), (parsed_path, parsed_value)
                in zip(wire_items, parsed_items)
            )
        ):
            for path, value, wire in wire_items:
                found.append(("body-json", path, value, wire))
        else:
            for path, value in parsed_items:
                found.append(("body-json", path, value, value))
        return found

    # XML 体：XXE/SQLi XML 场景把整段 XML 作为候选，供 DOCTYPE/ENTITY 与标签内容检测。
    lowered_type = content_type
    stripped_text = text.lstrip()
    if "xml" in lowered_type or (stripped_text.startswith("<") and not stripped_text.startswith("<<")):
        found.append(("body-xml", "", text, text))
        return found

    # 表单体：使用 parse_qsl 保留空值字段，正确处理 URL 编码的键值。
    if "application/x-www-form-urlencoded" in content_type or "=" in text:
        raw_wires = _form_wire_values(text)
        for index, (name, value) in enumerate(parse_qsl(text, keep_blank_values=True)):
            wire = raw_wires[index] if index < len(raw_wires) else value
            found.append(("body-form", name, value, wire))
    return found


def build_candidates(
    query: dict[str, list[str]],
    headers: dict[str, str],
    body: bytes,
    *,
    query_raw: str = "",
) -> list[Candidate]:
    """汇总请求中所有可注入位置的候选文本。

    收集来源：
        1. query 参数（location="query"）；
        2. 请求体 JSON 字符串或表单字段（location="body-json"/"body-form"）；
        3. 白名单请求头 ``INJECTABLE_HEADERS``，并按分号拆分为多个子项分别检查
           （例如 cookie 中各个 cookie 对、user-agent 中的分段）。

    对每个原始值都会执行多层 URL 解码得到 ``decoded``，并生成 ``sql_skeleton``
    结构骨架，供检测器按需选用原始/解码/骨架形式。``wire`` 保留请求在线路上的
    原始编码文本；未提供 ``query_raw`` 时退化为已解析的 query 值。

    参数：
        query: 查询参数字典，键为参数名，值为同名字符串列表（支持重复参数）。
        headers: 小写键名的请求头字典。
        body: 原始请求体字节串。
        query_raw: 原始未解码 query 串（可选，用于还原 ``wire``）。

    返回：
        Candidate 列表；无候选时返回空列表。
    """
    candidates: list[Candidate] = []
    query_wires = _query_wire_values(query_raw)

    # 处理查询参数：同名参数可能有多个值，逐个生成候选。
    for name, values in query.items():
        name_wires = query_wires.get(name, [])
        for index, value in enumerate(values):
            decoded = decode_layers(value)
            wire = name_wires[index] if index < len(name_wires) else value
            candidates.append(
                Candidate(
                    location="query",
                    name=name,
                    raw=value,
                    decoded=decoded,
                    skeleton=sql_skeleton(decoded),
                    wire=wire,
                )
            )

    # 处理请求体候选（JSON 叶子或表单字段）。
    for location, name, value, wire in _body_candidates(headers, body):
        decoded = decode_layers(value)
        candidates.append(
            Candidate(
                location=location,
                name=name,
                raw=value,
                decoded=decoded,
                skeleton=sql_skeleton(decoded),
                wire=wire,
            )
        )

    # 处理白名单请求头：按分号拆开，以便对 cookie 的每个键值对或 UA 片段单独建模。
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
                        wire=part,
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
    query_raw: str = "",
) -> NormalizedRequest:
    """将原始请求各部分组装为检测器可消费的 ``NormalizedRequest``。

    参数（全部仅限关键字传入）：
        request_id: 网关生成的唯一请求 ID（形如 ``r-xxxxxxxxxxxx``）。
        campaign_id: 所属评估战役 ID，来自 ``x-campaign-id`` 请求头。
        lab_id: 目标靶场 ID，来自 ``x-lab-id`` 请求头。
        method: HTTP 方法，此处会统一转为大写。
        host: 原始 Host 头值。
        path: 请求路径（不含查询串）。
        query: 已解析的查询参数映射。
        headers: 原始请求头；内部会生成全小写键名副本，大小写不敏感访问。
        body: 原始请求体字节串。
        client_ip: 客户端 IP 地址。
        timestamp: 请求开始时间（ISO 8601 UTC 字符串）。
        query_raw: 原始未解码 query 串（可选，用于还原候选的 wire 编码形态）。

    返回：
        填充了候选文本列表的 NormalizedRequest 实例。
    """
    # 统一将请求头键名转为小写，后续按小写键访问（如 content-type、host）。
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
        candidates=build_candidates(query, lowered_headers, body, query_raw=query_raw),
        client_ip=client_ip,
        timestamp=timestamp,
    )


def record_query_raw(record: dict) -> str:
    """取网关记录中的原始未解码 query 串；旧记录缺少字段时从 url 还原。"""
    raw = record.get("query_raw")
    if isinstance(raw, str):
        return raw
    try:
        return urlsplit(str(record.get("url") or "")).query
    except ValueError:
        return ""


def record_normalized_request(record: dict) -> NormalizedRequest:
    """把网关原始录制记录重建为 ``NormalizedRequest``（含全部候选，不做展示过滤）。"""
    try:
        body = base64.b64decode(record.get("body_b64") or "")
    except (ValueError, TypeError):
        body = b""
    raw_headers = record.get("headers")
    headers = (
        {str(key).lower(): str(value) for key, value in raw_headers.items()}
        if isinstance(raw_headers, dict) else {}
    )
    query = record.get("query") if isinstance(record.get("query"), dict) else {}
    return normalize_request(
        request_id=str(record.get("request_id") or ""),
        campaign_id=str(record.get("campaign_id") or ""),
        lab_id=str(record.get("lab_id") or ""),
        method=str(record.get("method") or "GET"),
        host=str(record.get("host") or ""),
        path=str(record.get("path") or ""),
        query=query,
        headers=headers,
        body=body,
        client_ip=str(record.get("client_ip") or ""),
        timestamp=str(record.get("timestamp") or ""),
        query_raw=record_query_raw(record),
    )


def record_candidates(record: dict) -> list[Candidate]:
    """返回网关记录内的全部候选（包含 cookie、header 与全部参数），不做展示筛选。"""
    return list(record_normalized_request(record).candidates)


def candidate_dicts(candidates: list[Candidate]) -> list[dict]:
    """把候选列表转换为 JSON 友好的字典列表（含 wire 原始编码）。"""
    return [
        {
            "location": candidate.location,
            "name": candidate.name,
            "raw": candidate.raw,
            "wire": candidate.wire or candidate.raw,
            "decoded": candidate.decoded,
            "skeleton": candidate.skeleton,
        }
        for candidate in candidates
    ]


def record_candidate_dicts(record: dict) -> list[dict]:
    """重建网关记录的全部候选并转换为字典列表。"""
    return candidate_dicts(record_candidates(record))


def request_hash(req: NormalizedRequest) -> str:
    """计算请求去重键：方法 + 路径结构 + 排序后的参数名 + 候选骨架集合。

    由于骨架已去除字面量，同一注入点不同字面量（数值/字符串）会得到相同哈希，
    适合把重复探测请求聚类。参数名排序保证键顺序变化不影响哈希。

    参数：
        req: 归一化请求对象。

    返回：
        64 位小写十六进制 SHA-256 摘要字符串。
    """
    import hashlib

    # 参数名排序后用逗号连接，消除字典遍历顺序差异。
    param_names = ",".join(sorted(req.query))
    # 候选骨架排序后用竖线连接，消除候选生成顺序差异。
    skeletons = "|".join(sorted(candidate.skeleton for candidate in req.candidates))
    payload = f"{req.method} {req.path}?{param_names}#{skeletons}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
