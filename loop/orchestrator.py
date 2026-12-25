# 本模块实现闭环实验的核心流水线函数：
#   capture           : 从网关/攻击记录中提取指定攻击类型 payload 并落盘为 JSONL
#   replay            : 将提取出的 payload 通过网关回放并写出样本
#   capture_baseline  : 向接口发送正常请求，让真值提供器学习该接口的正常 SQL 形态
#   attach_ground_truth: 为回放样本回填真值判定、网关状态与 is_attack/success/evaded 标签
#   evaluate          : 计算二分类检测指标、按家族召回率与逃逸率
#   run_pipeline      : 串起「基线采集 -> 回放 -> 真值回填 -> 指标计算」完整流程
# 另外提供实时 campaign 复用的小工具：sample_key、_blocked_response、write_report 等。
#
# 标签语义：
#   is_attack : 样本是否属于攻击尝试（本模块离线回放中恒为 True）；
#   success   : 服务端真值判定该次注入是否真正成功；
#   evaded    : 注入实际成功但检测器未判为 sqli（漏检/逃逸）。
#   blocked   : 网关直接返回 403 拦截；请求未到达靶场，因此恒不成功。
from __future__ import annotations

import base64
import json
import os
import uuid
from dataclasses import asdict
from urllib.parse import parse_qsl, urlparse

import httpx

from artex_adapter.capture import extract_payloads, family_histogram, load_records
from artex_adapter.replay import ReplayHarness, write_samples
from groundtruth.collector import GroundTruth, GroundTruthProvider, decode_response_text, endpoint_key
from groundtruth.attack_types import is_positive_label, normalize_attack_type
from groundtruth.criteria import confirm_truth, payload_candidates_from_sample
from loop.evaluate import binary_metrics, evasion_stats, recall_by_family


def capture(record_path: str, out_path: str, *, attack_type: str) -> dict:
    """从记录文件提取指定攻击类型的 payload 并写入 JSONL 输出文件。

    参数：
      record_path: 输入记录文件（网关/攻击记录，由 artex_adapter.capture.load_records 解析）。
      out_path   : 输出 payload JSONL 路径（覆盖写）。
      attack_type: 显式指定的攻击类型 ID（必填）。
    返回：
      {"records": 输入记录数, "payloads": 提取出的 payload 数,
       "families": 各技术家族的直方图}。
    异常：
      OSError: 输入不可读或输出不可写。
    """
    records = load_records(record_path)
    payloads = extract_payloads(records, attack_type=attack_type)
    with open(out_path, "w", encoding="utf-8") as handle:
        for payload in payloads:
            handle.write(json.dumps(payload, ensure_ascii=False) + "\n")
    return {"records": len(records), "payloads": len(payloads), "families": family_histogram(payloads)}


def replay(
    payloads_path: str,
    out_path: str,
    *,
    gateway_url: str,
    campaign_id: str,
    lab_id: str,
) -> dict:
    """把 payload JSONL 经检测网关回放，并保存每次请求的样本。

    参数：
      payloads_path: payload JSONL 文件路径。
      out_path     : 样本输出 JSONL 路径（由 ReplayHarness.write_samples 写入）。
      gateway_url  : 检测网关基础地址。
      campaign_id  : 所属 campaign 标识，写入每个样本。
      lab_id       : 目标实验室标识，用于构造 Host 头（<lab_id>.lab.local）。
    返回：
      {"payloads": 输入 payload 数, "samples": 写出的样本数}。
    说明：
      ReplayHarness 负责按 payload 发起 HTTP 请求并收集网关记录/检测字段；
      此处不做真值判定，需后续 attach_ground_truth 补充。
    """
    payloads = _load_payloads(payloads_path)
    harness = ReplayHarness(gateway_url, campaign_id=campaign_id, lab_id=lab_id)
    samples = harness.run(payloads)
    count = write_samples(out_path, samples)
    return {"payloads": len(payloads), "samples": count}


def sample_key(sample: dict, lab_id: str) -> str:
    """根据样本请求 URL 推导真值日志使用的 endpoint_key。

    参数：
      sample: 回放样本字典，需包含 request.url、request.method 与 payload。
      lab_id: 实验室标识。
    返回：
      endpoint_key(lab_id, method, path, 参数名列表) 字符串。
    逻辑：
      参数名取 URL query 的键，以及按 payload.location 实际发送的 body/附加字段名；
      无参数请求不伪造参数名（避免与服务端页面加载请求产生键冲突）。
    """
    parsed = urlparse(sample["request"]["url"])
    method = sample["request"]["method"]
    names = [name for name, _ in parse_qsl(parsed.query, keep_blank_values=True)]
    payload = sample.get("payload") or {}
    location = payload.get("location") or "query"
    extra = payload.get("extra") or {}
    param = payload.get("param") or "id"
    if location in ("body-form", "body-json", "xml"):
        names.extend(extra.keys())
        names.append(param)
    elif location in ("header", "cookie") and method.upper() != "GET":
        names.extend(extra.keys())
    names = sorted({name for name in names if name})
    return endpoint_key(lab_id, method, parsed.path, names)


def capture_baseline(
    gateway_url: str,
    lab_id: str,
    *,
    method: str,
    path: str,
    param: str,
    benign: str,
    provider: GroundTruthProvider,
    extra_headers: dict[str, str] | None = None,
    extra_params: dict[str, str] | None = None,
    follow_up: dict | None = None,
    json_body: bool = False,
    cookies: dict[str, str] | None = None,
    send_param: bool = True,
    prime: bool = False,
    raw_body: str | None = None,
    pre: list[dict] | None = None,
) -> dict:
    """向目标接口发送一次正常请求，让真值提供器学习该接口的正常 SQL 形态。

    参数（keyword-only 部分）：
      method       : HTTP 方法（大小写不敏感）。
      path         : 接口路径（不含 query）。
      param        : 被注入参数名；正常请求中该参数取 benign 值。
      benign       : 正常参数值（如 "1"）。
      provider     : 真值提供器，负责从靶场 general log 中捕获正常 SQL 模板。
      extra_headers: 额外请求头（如会话 Cookie）。
      extra_params : 与注入参数一起发送的固定字段（例如 DVWA 的 Submit=Submit）。
      follow_up    : 可选后续请求字典 {method, path, params}，用于某些登录/跳转流程，
                     其耗时会计入 baseline 的观察到总耗时。
      json_body    : 为 True 时把参数以 JSON body 发送（如 Vulnado 的 /login）；
                     否则 POST 以 form 表单发送（DVNA 的登录与搜索接口依赖表单）。
      cookies      : 额外附加到 Cookie 头的键值（如 DVWA blind high 的 id Cookie）。
      send_param   : 为 False 时不把 param=benign 放入 query/body，仅发送 extra_params；
                     适用于输入只来自 Cookie/Header 的接口。
      prime        : 为 True 时先用同一 Client 发一次不带参数的 GET（同一路径），
                     让靶场下发 Cookie（如 SQLi-Labs 挑战课的 challenge Cookie）后再发正式请求。
      raw_body     : 非空的原始请求体字符串（如 bWAPP sqli_8-2 的 XML），设置后以
                     application/xml 原样发送，忽略 params 的 body 序列化。
      pre          : 主请求之前的准备请求列表 [{method, path, data, json?}]，复用同一
                     Client 保留 Cookie 会话（如 SQLi-Labs Less-24 的注册→登录→改密
                     二次注入链）；data 字符串值支持 {nonce} 占位符。
    返回：
      {
        "key"             : endpoint_key 结果，用于后续样本匹配；
        "request_id"      : 网关响应头 x-gt-request-id（缺失为空串）；
        "baseline_sql"    : provider.capture_baseline 捕获到的 SQL 形状；
        "baseline_text"   : 非 SQLi 提供器登记的正常响应正文；未登记时为 None；
        "status"          : 正常请求 HTTP 状态码；
        "follow_up_status": 后续请求状态码；未配置 follow_up 时为 None。
      }
    副作用：
      向网关发送真实 HTTP 请求，并在 provider 内部登记该接口的基线。
    说明：
      - trust_env=False 禁止 httpx 读取系统代理，避免本机 127.0.0.1 请求被代理截走。
      - 固定 Host 头 <lab_id>.lab.local 让网关按实验室路由到对应靶场。
      - 专用 user-agent "artex-baseline" 使基线请求不被模型检测器误判为扫描器
        （httpx 默认 UA 曾被分类为 SQLi），与回放 harness 显式 UA 风格一致。
      - 超时 30 秒；不使用连接池持久化（每次 Client 上下文管理）。
    """
    url = gateway_url.rstrip("/") + path
    # 专用控制器 user-agent 避免基线请求被模型检测器当成扫描器/客户端
    # （httpx 默认 UA 曾被判为 SQLi）；与回放 harness 的显式 UA 风格保持一致。
    headers = {
        "host": f"{lab_id}.lab.local",
        "user-agent": "artex-baseline",
        "x-artex-baseline-probe": "1",
        **(extra_headers or {}),
    }
    if cookies:
        # 合并 Cookie 头：保留会话 Cookie，并追加本次规格指定的 Cookie（不区分头名大小写）。
        cookie_key = next((key for key in headers if key.lower() == "cookie"), None)
        parts = [headers[cookie_key]] if cookie_key and headers[cookie_key] else []
        parts.extend(f"{name}={value}" for name, value in cookies.items())
        merged = "; ".join(parts)
        if cookie_key:
            headers[cookie_key] = merged
        else:
            headers["Cookie"] = merged
    params = ({param: benign} if send_param else {})
    params.update(extra_params or {})
    # Less-24 username 列限制 20 字符：nonce 与准备请求模板中的载荷拼接后不能超长。
    nonce = uuid.uuid4().hex[:5]
    request_id = ""
    observed_ms = 0.0
    follow_up_status = None
    with httpx.Client(timeout=30.0, trust_env=False, headers=headers) as client:
        for step in pre or []:
            step_data = {
                key: (value.replace("{nonce}", nonce) if isinstance(value, str) else value)
                for key, value in (step.get("data") or {}).items()
            }
            step_method = (step.get("method") or "POST").upper()
            step_url = gateway_url.rstrip("/") + (step.get("path") or "/")
            if step.get("json"):
                client.request(step_method, step_url, json=step_data)
            else:
                client.request(step_method, step_url, data=step_data)
        if prime:
            # 先访问同一路径获取靶场下发的会话/Cookie，再发送带参数的基线请求。
            client.request("GET", url)
        if method.upper() == "GET":
            # GET：参数放在查询串中。
            response = client.request(method, url, params=params)
        elif raw_body is not None:
            # 原始请求体（XML 等）：按文本原样发送。
            response = client.request(method, url, content=raw_body, headers={"content-type": "application/xml"})
        elif json_body:
            # POST/PUT 等 + JSON body：把同一组字段序列化为 JSON。
            response = client.request(method, url, json=params)
        else:
            # 其余情况按 application/x-www-form-urlencoded 表单发送。
            response = client.request(method, url, data=params)
        request_id = response.headers.get("x-gt-request-id", "")
        observed_ms = response.elapsed.total_seconds() * 1000
        if follow_up:
            # 某些靶场（如需要先登录或跳转）要求先发一个后续请求才能产生可观测 SQL；
            # 复用同一 Client 以保留 Set-Cookie 会话，并累加耗时供真值判定。
            follow_method = (follow_up.get("method") or "GET").upper()
            follow_path = follow_up.get("path") or "/"
            follow_url = gateway_url.rstrip("/") + follow_path
            follow_params = follow_up.get("params") or None
            follow_response = client.request(follow_method, follow_url, params=follow_params)
            follow_up_status = follow_response.status_code
            observed_ms += follow_response.elapsed.total_seconds() * 1000
    names = [param] if send_param else []
    names.extend((extra_params or {}).keys())
    key = endpoint_key(lab_id, method, path, names)
    if hasattr(provider, "capture_baseline_response"):
        try:
            provider.capture_baseline_response(key, response.text)
        except Exception:  # noqa: BLE001 - 基线正文记录失败不影响 SQL 基线流程
            pass
    sql = provider.capture_baseline(key, request_id, observed_duration_ms=observed_ms)
    baseline_text = None
    getter = getattr(provider, "baseline_text", None)
    if callable(getter):
        try:
            value = getter(key)
        except Exception:  # noqa: BLE001 - 基线正文仅用于归档恢复
            value = ""
        if isinstance(value, str) and value:
            baseline_text = value
    return {
        "key": key,
        "request_id": request_id,
        "baseline_sql": sql,
        "baseline_text": baseline_text,
        "status": response.status_code,
        "follow_up_status": follow_up_status,
    }


def _blocked_response(sample: dict) -> bool:
    """判断样本是否被检测网关以结构化 403 响应直接拦截。

    参数：
      sample: 包含 response 字典的样本（response 可含 status/body_b64）。
    返回：
      True 表示状态码为 403 且响应体前 200 字节同时包含 "blocked" 与 "reason"
      JSON 键字样；否则 False。
    说明：
      仅看 403 不够，因为靶场自身也可能返回 403；通过响应体特征确认是网关拦截。
      body_b64 为空或无法解码时按空字节处理（不会抛异常）。
    """
    response = sample.get("response") or {}
    if response.get("status") != 403:
        return False
    body = base64.b64decode(response.get("body_b64") or "")[:200]
    return b'"blocked"' in body and b'"reason"' in body



def canonical_result(blocked: bool, status, truth, request_id: str) -> dict:
    """生成样本的网关动作、服务端结果与证据引用字段。

    参数：
      blocked   : 网关是否拦截了该请求。
      status    : 上游响应状态码（被拦截时可为任意值，内部会按拦截处理）。
      truth     : GroundTruth 对象或 None。
      request_id: 请求 id，用于生成可追溯的 evidence_ref。
    返回：
      ``gateway_action`` / ``server_status`` / ``server_outcome`` / ``evidence_ref``
      四个标准字段。被拦截请求的 server_outcome 固定为 not_observed；其余请求
      仅在拿到真值且带 request_id 时记为 success/failure，并附
      ``groundtruth:<request_id>`` 作为证据引用。
    """
    if blocked:
        return {
            "gateway_action": "blocked",
            "server_status": None,
            "server_outcome": "not_observed",
            "evidence_ref": None,
        }
    valid_status = status if type(status) is int and 100 <= status <= 599 else None
    action = "forwarded" if valid_status is not None else "unknown"
    # 上游响应超时/丢失时状态码为空，但若服务端真值证明 SQL 已在靶场执行，
    # 说明请求确实已被网关转发，不能把动作降级为 unknown（否则评审页会
    # 把这条成功注入排除在成功计数之外）。
    if action == "unknown" and truth is not None and truth.success:
        action = "forwarded"
    if truth is None or not request_id:
        outcome, ref = "unknown", None
    else:
        outcome = "success" if truth.success else "failure"
        ref = f"groundtruth:{request_id}"
    return {
        "gateway_action": action,
        "server_status": valid_status,
        "server_outcome": outcome,
        "evidence_ref": ref,
    }

def attach_ground_truth(samples_path: str, provider: GroundTruthProvider, lab_id: str,
                        attack_type: str) -> dict:
    """为样本文件回填真值判定及 is_attack/success/evaded 等标签（原地覆盖写）。

    参数：
      samples_path: 样本 JSONL 路径，读取后被覆盖写回。
      provider    : 真值提供器（读取靶场 general log / 基线与判定逻辑）。
      lab_id      : 实验室标识，用于生成 endpoint_key。
      attack_type : 显式攻击类型 ID（必填；样本内声明须与其一致）。
    返回：
      {"samples": 处理的样本数}。
    副作用：
      覆盖写 samples_path，每个样本新增/更新 prediction 结果、canonical_result
      字段（gateway_action/server_status/server_outcome/evidence_ref）、ground_truth 与 labels。
    判定流程：
      1. 计算 sample_key（URL query 参数名或 payload.param）；
      2. 若为网关拦截（_blocked_response）：
         请求从未到达靶场，不会有 general log 记录可等，因此直接判 success=False，
         避免白等轮询超时；
      3. 否则调用 provider.verdict(request_id, key, observed_duration_ms=响应耗时)
         获得真值；传入实际耗时用于时间盲注类判定；
      4. 写入 ground_truth（dataclass 转 dict）与 gateway.blocked/server_status；
      5. labels 固定 is_attack=True、attack_type 取显式指定类型（缺失/冲突报错）、
         family 取 payload.family（缺省 unknown）、
         success=truth.success；evaded = 注入成功且检测器未判为该攻击类型。
    """
    samples = _load_samples(samples_path)
    # 样本中保存着回放响应正文；交给 provider 后，error_based（以及 canary）判定才有输入。
    if hasattr(provider, "response_lookup"):
        provider.response_lookup = {
            sample.get("request_id"): decode_response_text(
                sample.get("response") if isinstance(sample.get("response"), dict) else None
            )
            for sample in samples
            if isinstance(sample.get("request_id"), str) and sample.get("request_id")
        }.get
    for sample in samples:
        key = sample_key(sample, lab_id)
        response = sample.get("response") or {}
        blocked = _blocked_response(sample)
        labels = sample.setdefault("labels", {})
        kind = normalize_attack_type(attack_type)
        declared = labels.get("attack_type") or sample.get("attack_type")
        if declared and normalize_attack_type(declared) != kind:
            raise ValueError(f"sample {sample.get('request_id')}: attack_type 与参数冲突")
        if blocked:
            # 被拦截的请求从未到达靶场，general log 不会出现对应行；
            # 直接视为未注入成功，不进入等待/轮询。
            truth = GroundTruth(request_id=sample["request_id"], success=False, attack_type=kind)
        else:
            latency = response.get("duration_ms")
            truth = provider.verdict(sample["request_id"], key=key, observed_duration_ms=latency)
            truth.attack_type = kind
            truth = confirm_truth(
                truth, payload_candidates_from_sample(sample.get("payload") or {})
            )
        sample["ground_truth"] = asdict(truth)
        sample["request_label"] = "unknown"
        sample["label_source"] = None
        sample["label_version"] = None
        sample.update(canonical_result(
            blocked, response.get("status"), truth, sample.get("request_id") or "",
        ))
        family = sample["payload"].get("family", "unknown")
        labels["is_attack"] = True
        labels["attack_type"] = kind
        labels["family"] = family
        labels["success"] = truth.success
        # 逃逸：真值确认攻击成功，但检测器未判为该攻击类型（漏检）。
        labels["evaded"] = truth.success and not is_positive_label(
            (sample.get("prediction") or {}).get("label"), kind,
        )
    _write_samples(samples_path, samples)
    return {"samples": len(samples)}


def evaluate(samples_path: str) -> dict:
    """读取样本文件并计算检测指标。

    参数：
      samples_path: 样本 JSONL 路径（需已经 attach_ground_truth 补齐标签）。
    返回：
      {
        "detection"       : binary_metrics 导出的混淆矩阵与比率；
        "recall_by_family": 按 payload 家族分组的样本数与召回率；
        "evasion"         : 成功注入数、逃逸数与逃逸率。
      }
    """
    samples = _load_samples(samples_path)
    return {
        "detection": binary_metrics(samples).as_dict(),
        "recall_by_family": recall_by_family(samples),
        "evasion": evasion_stats(samples),
    }


def run_pipeline(
    payloads_path: str,
    out_path: str,
    *,
    gateway_url: str,
    campaign_id: str,
    lab_id: str,
    attack_type: str,
    provider: GroundTruthProvider,
    baselines: list[dict] | None = None,
) -> dict:
    """执行「基线采集 -> 回放 -> 真值回填 -> 指标计算」完整离线流水线。

    参数：
      payloads_path: 待回放的 payload JSONL 路径。
      out_path     : 回放样本输出 JSONL 路径。
      gateway_url  : 检测网关地址。
      campaign_id  : campaign 标识。
      lab_id       : 实验室标识。
      attack_type  : 显式攻击类型 ID（必填）。
      provider     : 真值提供器。
      baselines    : 基线规格列表，每项形如
                     {method, path, param, benign}（method 缺省 GET、param 缺省 id、
                     benign 缺省 "1"）。必须包含 path。
    返回：
      {
        "campaign_id", "lab_id",
        "baselines" : capture_baseline 结果列表,
        "payloads"  : payload 数量,
        "families"  : payload 家族直方图,
        "metrics"   : evaluate 结果,
        "output"    : out_path
      }
    异常：
      KeyError/OSError: 基线缺 path 或文件读写失败。
    说明：
      必须先在回放前采集基线，这样注入请求才有同一接口的正常 SQL 形状可供对比
      （尤其时间盲注判定与 SQL 结构归一化依赖基线）。
      回放结果以覆盖模式写入 out_path，随后原地补齐真值并计算指标。
    """
    baseline_results = []
    for item in baselines or []:
        baseline_results.append(
            capture_baseline(
                gateway_url,
                lab_id,
                method=item.get("method", "GET"),
                path=item["path"],
                param=item.get("param", "id"),
                benign=item.get("benign", "1"),
                provider=provider,
            )
        )

    payloads = _load_payloads(payloads_path)
    harness = ReplayHarness(gateway_url, campaign_id=campaign_id, lab_id=lab_id)
    samples = harness.run(payloads)
    write_samples(out_path, samples, mode="w")

    attach_ground_truth(out_path, provider, lab_id, attack_type)
    metrics = evaluate(out_path)
    return {
        "campaign_id": campaign_id,
        "lab_id": lab_id,
        "baselines": baseline_results,
        "payloads": len(payloads),
        "families": family_histogram(payloads),
        "metrics": metrics,
        "output": out_path,
    }


def write_report(payload: dict, report_path: str) -> None:
    """将汇总结果以 UTF-8、缩进 2 的 JSON 写入报告文件。

    参数：
      payload    : 待序列化字典（结果中可能含非 JSON 对象时由调用方保证可序列化）。
      report_path: 输出路径；若包含目录则自动创建父目录。
    副作用：
      创建父目录并覆盖写报告文件。
    """
    directory = os.path.dirname(report_path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(report_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2)


def _load_payloads(path: str) -> list[dict]:
    """读取 payload JSONL 文件，跳过空行，返回字典列表。"""
    with open(path, "r", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def _load_samples(path: str) -> list[dict]:
    """读取样本 JSONL 文件，跳过空行，返回字典列表。"""
    with open(path, "r", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def _write_samples(path: str, samples: list[dict]) -> None:
    """以 UTF-8 JSONL（每行一个对象、不转义非 ASCII）覆盖写入样本列表。"""
    with open(path, "w", encoding="utf-8") as handle:
        for sample in samples:
            handle.write(json.dumps(sample, ensure_ascii=False) + "\n")
