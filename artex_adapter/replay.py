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
import uuid
from dataclasses import asdict, dataclass, field
from urllib.parse import urlencode

import httpx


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
        detection: 网关检测结果（label/score/hits/检测器名称与版本）。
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
    detection: dict = field(default_factory=dict)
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
                samples.append(self._send(client, payload))
        return samples

    def _send(self, client: httpx.Client, payload: dict) -> ReplaySample:
        """将单个载荷按注入位置组装为 HTTP 请求并发送，构造回放样本。

        参数:
            client: 复用的 httpx 客户端。
            payload: 载荷字典，至少包含 method/path/param/raw/location，
                可选 ``extra``（同位置附加参数）、``follow_up``（后续请求）、
                ``decoded`` 与 ``family``。

        返回:
            记录请求、响应与检测结果的 ``ReplaySample``。

        异常:
            httpx 请求异常会向上抛出（由调用方处理）。
        """
        method = (payload.get("method") or "GET").upper()
        path = payload.get("path") or "/"
        param = payload.get("param") or "id"
        value = payload.get("raw") or ""
        location = payload.get("location") or "query"

        url = self.gateway_url + path
        params = None
        content = None
        headers = {
            "x-campaign-id": self.campaign_id,
            "x-lab-id": self.lab_id,
            "user-agent": "artex-replay/0.1",
            # 额外头放在最后，允许调用方覆盖默认值。
            **self.extra_headers,
        }

        # 按注入位置决定把载荷放到查询串、表单、JSON 还是请求头中。
        if location == "query":
            params = {param: value, **(payload.get("extra") or {})}
        elif location in ("body-form",):
            headers["content-type"] = "application/x-www-form-urlencoded"
            content = urlencode({param: value, **(payload.get("extra") or {})})
        elif location in ("body-json", "body"):
            headers["content-type"] = "application/json"
            content = json.dumps({param: value, **(payload.get("extra") or {})})
        elif location == "header":
            headers[param] = value
        else:
            # 未知位置退化为查询串注入。
            params = {param: value}

        response = client.request(method, url, params=params, headers=headers, content=content)
        # 网关会在响应头回传请求 id 与检测结果，便于与服务端真值关联。
        request_id = response.headers.get("x-gt-request-id", "")
        duration_ms = response.elapsed.total_seconds() * 1000
        follow_up_status = None
        follow_up = payload.get("follow_up")
        # 第二步请求：用于需要先写入再触发的场景（如二次注入/存储型）。
        # 若首请求被网关拦截（403），则不再发送后续请求。
        if follow_up and response.status_code != 403:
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
            seed_id=seed_id_for(payload.get("decoded") or value),
            lab=self.lab_id,
            source="replay",
            payload={
                "raw": value,
                "decoded": payload.get("decoded") or value,
                "location": location,
                "param": param,
                "family": payload.get("family", "unknown"),
            },
            request={
                "method": method,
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
            },
            detection={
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
            },
        )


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
