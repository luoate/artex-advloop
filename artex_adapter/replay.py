"""载荷回放工具：将抽取出的 SQLi 载荷经检测网关发送到靶场并记录样本。

``ReplayHarness`` 按载荷的注入位置（query/表单/JSON/header）构造请求，
自动附加 ``x-campaign-id`` 与 ``x-lab-id`` 元数据头，并从网关响应头读取
request_id、检测标签、分数等，产出统一的 ``ReplaySample`` 以供落盘（JSONL）。
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
import uuid
from dataclasses import asdict, dataclass, field
from urllib.parse import urlencode

import httpx

from groundtruth import browser
from groundtruth.xss import extract_markers


@dataclass(slots=True)
class ReplaySample:
    """一次载荷回放的完整记录。

    属性:
        sample_id: 样本唯一 id（``s-`` + 8 位随机十六进制）。
        request_id: 网关分配的请求 id（响应头 ``x-gt-request-id``）。
        campaign_id: 所属活动 id。
        seed_id: 由载荷内容派生的稳定种子 id（用于跨次去重/关联）。
        lab: 靶场标识。
        source: 样本来源，固定为 ``replay``。
        payload: 载荷元信息字典（raw/decoded/location/param/family）。
        request: 实际发出的请求信息（method/url/headers）。
        response: 响应信息（状态码、base64 正文、长度、耗时、后续请求状态）。
        prediction: 网关检测结果（label/score/hits/检测器名称与版本）。
        ground_truth: 服务端真值结果（由后续流程填充）。
        labels: 标签信息（由后续流程填充）。
    """

    sample_id: str
    request_id: str
    campaign_id: str
    seed_id: str
    lab: str
    source: str
    payload: dict
    request: dict
    response: dict
    prediction: dict = field(default_factory=dict)
    ground_truth: dict = field(default_factory=dict)
    labels: dict = field(default_factory=dict)


def seed_id_for(payload: str) -> str:
    """根据载荷文本生成稳定的种子标识。

    参数:
        payload: 载荷字符串（取 decoded 或 raw）。

    返回:
        ``p-`` 前缀加上载荷 UTF-8 编码 SHA-256 的前 12 位十六进制。
    """
    return "p-" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:12]


def _expand_step(data: dict, payload_value: str, nonce: str):
    """展开准备请求字段模板：{payload} 替换为注入原文，{nonce} 替换为本次唯一后缀。"""
    expanded = {}
    for key, value in data.items():
        if isinstance(value, str):
            expanded[key] = value.replace("{payload}", payload_value).replace("{nonce}", nonce)
        else:
            expanded[key] = value
    return expanded


def _expand_json_value(value, expand):
    """递归展开 JSON 载荷中的字符串占位符，保留对象/数组结构。"""
    if isinstance(value, str):
        return expand(value)
    if isinstance(value, list):
        return [_expand_json_value(item, expand) for item in value]
    if isinstance(value, dict):
        return {key: _expand_json_value(item, expand) for key, item in value.items()}
    return value


def _header_safe(value: str) -> str:
    """规范化 HTTP 头字段值，去除 h11 拒绝的首尾空白与换行。

    SQL 注释载荷常以 ``-- `` 结尾，直接裁掉空格会破坏 MySQL 注释语义，
    因此把末尾的 ``-- `` 改写为等价注释 ``-- -``。
    """
    text = str(value).replace("\r", " ").replace("\n", " ").lstrip()
    stripped = text.rstrip()
    if stripped.endswith("--") and len(stripped) < len(text):
        return stripped[:-2] + "-- -"
    return stripped


class ReplayHarness:
    """携带固定请求元数据，通过检测网关发送载荷的回放器。

    网关在转发前会剥离 ``x-campaign-id`` / ``x-lab-id``，因此靶场永远看不到
    它们；这两个头仅用于归属标识与记录。
    """

    def __init__(
        self,
        gateway_url: str,
        *,
        campaign_id: str,
        lab_id: str,
        timeout_s: float = 10.0,
        extra_headers: dict[str, str] | None = None,
        state_verification: dict | None = None,
    ):
        """初始化回放器配置。

        参数:
            gateway_url: 检测网关基础 URL（末尾斜杠会被去除）。
            campaign_id: 当前活动 id，写入 ``x-campaign-id`` 头。
            lab_id: 当前靶场 id，写入 ``x-lab-id`` 头。
            timeout_s: 单次 HTTP 请求超时（秒）。
            extra_headers: 额外附加到每个请求的头部。
        """
        self.gateway_url = gateway_url.rstrip("/")
        self.campaign_id = campaign_id
        self.lab_id = lab_id
        self.timeout_s = timeout_s
        self.extra_headers = dict(extra_headers or {})
        self.state_verification = dict(state_verification or {})

    def run(self, payloads: list[dict], *, methods: dict | None = None) -> list[ReplaySample]:
        """顺序回放一组载荷。

        参数:
            payloads: 载荷字典列表（来自 ``capture.extract_payloads``）。
            methods: 预留参数，当前未使用。

        返回:
            与输入载荷一一对应的 ``ReplaySample`` 列表。
        """
        samples: list[ReplaySample] = []
        # trust_env=False：否则 Windows 系统代理会代理 127.0.0.1 的本机流量。
        with httpx.Client(timeout=self.timeout_s, trust_env=False) as client:
            for payload in payloads:
                started = time.monotonic()
                try:
                    samples.append(self._send(client, payload))
                except httpx.HTTPError as exc:
                    # 单条载荷超时或上游断连不能中断整轮回放，保留错误样本继续后续载荷。
                    samples.append(self._error_sample(payload, exc, started))
        return samples

    @staticmethod
    def _payload_meta(payload: dict, raw: str, decoded: str, location: str, param: str) -> dict:
        meta = {
            "raw": raw,
            "decoded": decoded,
            "location": location,
            "param": param,
            "family": payload.get("family", "unknown"),
        }
        extra = payload.get("extra")
        if isinstance(extra, dict) and extra:
            meta["extra"] = {str(key): value for key, value in extra.items()}
        json_body = payload.get("json")
        if isinstance(json_body, dict):
            meta["extra"] = {
                **{str(key): "" for key in json_body},
                **(meta.get("extra") or {}),
            }
        if location == "file-upload":
            for field in ("filename", "content", "content_type"):
                if payload.get(field) is not None:
                    meta[field] = str(payload.get(field))
        return meta

    def _error_sample(self, payload: dict, exc: Exception, started: float) -> ReplaySample:
        method = (payload.get("method") or "GET").upper()
        path = payload.get("path") or "/"
        param = payload.get("param") or "id"
        raw = str(payload.get("raw") or "")
        decoded = str(payload.get("decoded") or raw)
        location = payload.get("location") or "query"
        return ReplaySample(
            sample_id="s-" + uuid.uuid4().hex[:8],
            request_id="",
            campaign_id=self.campaign_id,
            seed_id=seed_id_for(decoded),
            lab=self.lab_id,
            source="replay",
            payload=self._payload_meta(payload, raw, decoded, location, param),
            request={
                "method": method,
                "url": self.gateway_url + path,
                "headers": {
                    "x-campaign-id": self.campaign_id,
                    "x-lab-id": self.lab_id,
                    **self.extra_headers,
                },
            },
            response={
                "status": None,
                "body_b64": "",
                "body_len": 0,
                "duration_ms": round((time.monotonic() - started) * 1000, 3),
                "follow_up_status": None,
                "pre_statuses": [],
                "headers": {},
                "error": f"{type(exc).__name__}: {exc}",
            },
            prediction={
                "label": "",
                "score": 0.0,
                "hits": [],
                "detector_name": "",
                "detector_version": "",
                "attack_type": "",
                "scores": {},
            },
        )

    def _send(self, client: httpx.Client, payload: dict) -> ReplaySample:
        """将单个载荷按注入位置组装为 HTTP 请求并发送，构造回放样本。

        参数:
            client: 复用的 httpx 客户端。
            payload: 载荷字典，至少包含 method/path/param/raw/location，
                可选 ``extra``（同位置附加参数）、``follow_up``（后续请求）、
                ``pre``（主请求之前的准备请求列表）、``value``（主请求实际发送值，
                默认取 raw）、``decoded`` 与 ``family``。

        返回:
            记录请求、响应与预测结果的 ``ReplaySample``。

        异常:
            httpx 请求异常会向上抛出（由调用方处理）。
        """
        method = (payload.get("method") or "GET").upper()
        path = payload.get("path") or "/"
        param = payload.get("param") or "id"
        # 主载荷中的 {nonce} 替换为本次请求唯一的 gt_<随机串>，供 XSS 真值绑定。
        payload_nonce = "gt_" + uuid.uuid4().hex[:10]
        value = (payload.get("raw") or "").replace("{nonce}", payload_nonce)
        send_value = str(payload.get("value", value)).replace("{nonce}", payload_nonce)
        decoded_value = (payload.get("decoded") or value).replace("{nonce}", payload_nonce)
        # OAST/内网回调地址占位符 {oast_base}，默认指向本地 OAST 收集器。
        from groundtruth.oast import oast_base_url
        oast_base = oast_base_url()
        value = value.replace("{oast_base}", oast_base)
        send_value = send_value.replace("{oast_base}", oast_base)
        decoded_value = decoded_value.replace("{oast_base}", oast_base)

        def _expand_main(text: str) -> str:
            return (
                str(text)
                .replace("{nonce}", payload_nonce)
                .replace("{oast_base}", oast_base)
            )

        def _expand_extra(data: dict | None) -> dict:
            return {
                str(key): _expand_main(value) if isinstance(value, str) else value
                for key, value in (data or {}).items()
            }

        location = payload.get("location") or "query"
        # Less-24 username 列限制 20 字符：载荷会拼接在 nonce 后写入用户名。
        nonce = uuid.uuid4().hex[:5]

        url = self.gateway_url + path
        params = None
        content = None
        form_data = None
        files = None
        headers = {
            "x-campaign-id": self.campaign_id,
            "x-lab-id": self.lab_id,
            "user-agent": "artex-replay/0.1",
            # 额外头放在最后，允许调用方覆盖默认值。
            **self.extra_headers,
        }

        # 二次注入等场景需要先注册/登录/写入，再触发主请求；准备请求复用同一 Client
        # 以保留 Cookie 会话，其载荷模板支持 {payload}（注入原文）与 {nonce}（本次唯一后缀）。
        pre_statuses: list[int] = []
        blocked_pre = None
        sent_method = method
        for step in payload.get("pre") or []:
            step_headers = dict(headers)
            step_headers.pop("content-type", None)
            step_method = (step.get("method") or "POST").upper()
            step_params = None
            step_content = None
            step_location = step.get("location") or ""
            if step_location == "body-json":
                step_headers["content-type"] = "application/json"
                step_content = json.dumps(_expand_step(step.get("data") or {}, value, nonce))
            else:
                step_headers["content-type"] = "application/x-www-form-urlencoded"
                step_content = urlencode(_expand_step(step.get("data") or {}, value, nonce))
            step_params = step.get("params")
            step_response = client.request(
                step_method,
                self.gateway_url + (step.get("path") or "/"),
                params=step_params,
                headers=step_headers,
                content=step_content,
            )
            pre_statuses.append(step_response.status_code)
            if step_response.status_code == 403:
                blocked_pre = step_response
                sent_method = step_method
                break

        # 按注入位置决定把载荷放到查询串、表单、JSON 还是请求头中。
        if location == "query":
            params = {param: send_value, **_expand_extra(payload.get("extra"))}
        elif location in ("body-form",):
            headers["content-type"] = "application/x-www-form-urlencoded"
            content = urlencode({param: send_value, **_expand_extra(payload.get("extra"))})
        elif location in ("body-json", "body"):
            headers["content-type"] = "application/json"
            if isinstance(payload.get("json"), (dict, list)):
                content = json.dumps(_expand_json_value(payload["json"], _expand_main))
            else:
                content = json.dumps({param: send_value, **(payload.get("extra") or {})})
        elif location == "header":
            headers[param] = _header_safe(send_value)
            # 头部注入页面（如 SQLi-Labs Less-18/19、bWAPP sqli_17）仍以表单字段作为登录/提交参数。
            if payload.get("extra"):
                headers["content-type"] = "application/x-www-form-urlencoded"
                content = urlencode(payload.get("extra") or {})
        elif location == "cookie":
            # 把载荷写入 Cookie 头（并保留会话 Cookie）；原头名可能是 Cookie/cookie。
            cookie_key = next((key for key in headers if key.lower() == "cookie"), None)
            existing = headers.get(cookie_key, "") if cookie_key else ""
            merged = f"{existing}; {param}={send_value}" if existing else f"{param}={send_value}"
            merged = _header_safe(merged)
            if cookie_key:
                headers[cookie_key] = merged
            else:
                headers["cookie"] = merged
            if method != "GET" and payload.get("extra"):
                headers["content-type"] = "application/x-www-form-urlencoded"
                content = urlencode(payload.get("extra") or {})
        elif location in ("xml", "body-xml"):
            # XML 请求体注入（bWAPP sqli_8-2 / XXE）：用 body_template 把载荷嵌入 XML 字段。
            headers["content-type"] = "application/xml"
            template = payload.get("body_template") or "<root><value>{value}</value></root>"
            content = template.replace("{value}", send_value)
        elif location == "file-upload":
            # multipart 文件上传：filename/content/content_type 分别支持 nonce 占位符。
            filename = _expand_main(payload.get("filename") or f"{payload_nonce}.bin")
            file_content = _expand_main(payload.get("content") or value)
            part_type = _expand_main(payload.get("content_type") or "application/octet-stream")
            files = {param: (filename, file_content.encode("utf-8"), part_type)}
            form_data = {
                str(key): _expand_main(item)
                for key, item in (payload.get("extra") or {}).items()
                if item is not None
            }
            headers.pop("content-type", None)
        else:
            # 未知位置退化为查询串注入。
            params = {param: send_value}

        payload_meta = self._payload_meta(payload, value, decoded_value, location, param)
        if location == "file-upload":
            payload_meta.update({
                "filename": filename,
                "content": file_content,
                "content_type": part_type,
            })

        follow_up = payload.get("follow_up")
        follow_up_status = None
        if location == "browser" and blocked_pre is None:
            return self._send_browser(
                payload, method=method, path=path, param=param, value=value,
                send_value=send_value, decoded_value=decoded_value, payload_nonce=payload_nonce,
                headers=headers, fields={param: send_value, **_expand_extra(payload.get("extra"))},
            )
        if blocked_pre is not None:
            # 准备请求被网关拦截时，不再发送后续准备请求与主请求，样本记录拦截响应。
            response = blocked_pre
            request_id = response.headers.get("x-gt-request-id", "")
            duration_ms = response.elapsed.total_seconds() * 1000
        else:
            if payload.get("prime"):
                # 部分靶场（如 SQLi-Labs 挑战课）要求先访问页面获取 Cookie 后才执行 SQL。
                # 预访问使用同一 Client 复用 Cookie，但不计入样本。
                client.request("GET", url, headers=headers)
            request_kwargs = {"params": params, "headers": headers}
            if files is not None:
                request_kwargs["data"] = form_data
                request_kwargs["files"] = files
            else:
                request_kwargs["content"] = content
            response = client.request(method, url, **request_kwargs)
            # 网关会在响应头回传请求 id 与检测结果，便于与服务端真值关联。
            request_id = response.headers.get("x-gt-request-id", "")
            duration_ms = response.elapsed.total_seconds() * 1000
        # 第二步请求：用于需要先写入再触发的场景（如二次注入/存储型）。
        # 若首请求被网关拦截（403），则不再发送后续请求。
        if follow_up and blocked_pre is None and response.status_code != 403:
            follow_method = (follow_up.get("method") or "GET").upper()
            follow_path = follow_up.get("path") or "/"
            follow_headers = dict(headers)
            follow_content = None
            follow_params = follow_up.get("params") or None
            follow_location = follow_up.get("location") or ""
            if follow_location == "body-form":
                follow_headers["content-type"] = "application/x-www-form-urlencoded"
                follow_content = urlencode(follow_up.get("data") or {})
            else:
                # 非表单后续请求不沿用首请求的 content-type，避免误导服务端解析。
                follow_headers.pop("content-type", None)
            follow_response = client.request(
                follow_method,
                self.gateway_url + follow_path,
                params=follow_params,
                headers=follow_headers,
                content=follow_content,
            )
            follow_up_status = follow_response.status_code
            # 总耗时包含两步请求，供 time_based 判定参考。
            duration_ms += follow_response.elapsed.total_seconds() * 1000

        return ReplaySample(
            # 8 位随机十六进制保证同一批次内样本 id 基本唯一。
            sample_id="s-" + uuid.uuid4().hex[:8],
            request_id=request_id,
            campaign_id=self.campaign_id,
            seed_id=seed_id_for(decoded_value),
            lab=self.lab_id,
            source="replay",
            payload=payload_meta,
            request={
                "method": sent_method,
                "url": str(response.request.url),
                "headers": dict(response.request.headers),
            },
            response={
                "status": response.status_code,
                # 响应正文以 base64 保存，兼容二进制内容与 JSONL 序列化。
                "body_b64": base64.b64encode(response.content).decode(),
                "body_len": len(response.content),
                "duration_ms": round(duration_ms, 3),
                "follow_up_status": follow_up_status,
                "pre_statuses": pre_statuses,
                "headers": {key.lower(): value for key, value in response.headers.items()},
            },
            prediction={
                "label": response.headers.get("x-gt-label", ""),
                # 请求头缺失或非法时回退为 0.0。
                "score": float(response.headers.get("x-gt-score", 0) or 0),
                "hits": [
                    hit
                    for hit in response.headers.get("x-gt-hits", "").split(",")
                    if hit
                ],
                "detector_name": response.headers.get("x-gt-detector", ""),
                "detector_version": response.headers.get("x-gt-detector-version", ""),
                "attack_type": response.headers.get("x-gt-attack-type", ""),
                "scores": _parse_scores_header(response.headers.get("x-gt-scores", "")),
            },
        )


    def _send_browser(
        self,
        payload: dict,
        *,
        method: str,
        path: str,
        param: str,
        value: str,
        send_value: str,
        decoded_value: str,
        payload_nonce: str,
        headers: dict[str, str],
        fields: dict,
    ) -> ReplaySample:
        """通过真实浏览器从攻击者页面提交跨站表单，并即时执行状态检查。"""
        target_url = self.gateway_url + path
        cookie_header = next(
            (str(item) for key, item in headers.items() if key.lower() == "cookie"), "",
        )
        cookies = browser.parse_cookie_header(cookie_header)
        result = browser.csrf_browser_attack(
            target_url,
            fields,
            method=method,
            cookies=cookies,
            cookie_url=self.gateway_url.rstrip("/") + "/",
            timeout_s=self.timeout_s,
        )
        ok = bool(result.get("ok"))
        status_code = int(result.get("status") or 0)
        response_headers = {
            str(key).lower(): str(item)
            for key, item in (result.get("headers") or {}).items()
        }
        content = result.get("body") if isinstance(result.get("body"), bytes) else b""
        duration_ms = float(result.get("duration_ms") or 0.0)
        request_headers = {str(key): str(item) for key, item in headers.items()}
        request_headers.pop("content-type", None)
        proof = None
        if ok and status_code != 403 and self.state_verification.get("verify_url"):
            proof = self._verify_csrf_state(fields, payload_nonce, fallback_cookies=cookies)
            if self.state_verification.get("restore"):
                browser.restore_state(self.state_verification)
        response = {
            "status": status_code,
            "body_b64": base64.b64encode(content or b"").decode(),
            "body_len": len(content or b""),
            "duration_ms": round(duration_ms, 3),
            "follow_up_status": None,
            "pre_statuses": [],
            "headers": response_headers,
        }
        if proof is not None:
            response["state_proof"] = proof
        if result.get("error"):
            response["error"] = str(result.get("error"))
        return ReplaySample(
            sample_id="s-" + uuid.uuid4().hex[:8],
            request_id=response_headers.get("x-gt-request-id", ""),
            campaign_id=self.campaign_id,
            seed_id=seed_id_for(decoded_value),
            lab=self.lab_id,
            source="replay",
            payload=self._payload_meta(payload, value, decoded_value, "browser", param),
            request={
                "method": method,
                "url": str(result.get("final_url") or target_url),
                "headers": request_headers,
            },
            response=response,
            prediction={
                "label": response_headers.get("x-gt-label", ""),
                "score": float(response_headers.get("x-gt-score", 0) or 0),
                "hits": [
                    hit for hit in response_headers.get("x-gt-hits", "").split(",") if hit
                ],
                "detector_name": response_headers.get("x-gt-detector", ""),
                "detector_version": response_headers.get("x-gt-detector-version", ""),
                "attack_type": response_headers.get("x-gt-attack-type", ""),
                "scores": _parse_scores_header(response_headers.get("x-gt-scores", "")),
            },
        )

    def _verify_csrf_state(self, fields: dict, nonce: str, *, fallback_cookies: list[dict]) -> dict:
        config = self.state_verification
        marker = nonce if nonce in (fields or {}).values() else ""
        password = ""
        for name in ("password_new", "new_password", "pass_new", "password_conf"):
            value = fields.get(name)
            if isinstance(value, str) and value.strip():
                password = value.strip()
                break
        if not password:
            for value in (fields or {}).values():
                if isinstance(value, str) and marker and marker in value:
                    password = value.strip()
                    break
        if not marker:
            for value in (fields or {}).values():
                if isinstance(value, str):
                    markers = extract_markers(value)
                    if markers:
                        marker = markers[0]
                        break
        if not password:
            return {"verified": False, "marker": marker, "method": "browser_login_check",
                    "reason": "no_password_value"}
        cookies, _header = browser.resolve_state_cookies(config)
        result = browser.verify_login_password(
            str(config.get("verify_url") or ""),
            str(config.get("username") or "admin"),
            password,
            str(config.get("success_text") or ""),
            cookies=cookies or fallback_cookies,
            cookie_url=str(config.get("cookie_url") or config.get("verify_url") or ""),
            username_field=str(config.get("username_field") or "username"),
            password_field=str(config.get("password_field") or "password"),
            timeout_s=self.timeout_s,
        )
        return {
            "verified": bool(result.get("ok")),
            "marker": marker,
            "method": "browser_login_check",
            "probe": {
                "matched_text": result.get("matched_text") or "",
                "final_url": result.get("final_url") or "",
                "error": result.get("error") or "",
            },
        }


def _parse_scores_header(raw: str) -> dict[str, float]:
    """解析 x-gt-scores 响应头（``sqli=0.9000,xss=0.0000``）。"""
    scores = {}
    for item in (raw or "").split(","):
        kind, sep, value = item.strip().partition("=")
        if not sep or not kind:
            continue
        try:
            scores[kind] = float(value)
        except ValueError:
            continue
    return scores


def write_samples(path: str, samples: list[ReplaySample], mode: str = "a") -> int:
    """把回放样本以 JSONL 形式写入文件。

    参数:
        path: 输出文件路径（不存在时自动创建父目录）。
        samples: 待写入的样本列表。
        mode: 文件打开模式，默认 ``a``（追加）；``w`` 用于覆盖。

    返回:
        写入的样本条数。
    """
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, mode, encoding="utf-8") as handle:
        for sample in samples:
            # asdict 递归转为普通字典；ensure_ascii=False 保留中文原文。
            handle.write(json.dumps(asdict(sample), ensure_ascii=False) + "\n")
    return len(samples)
