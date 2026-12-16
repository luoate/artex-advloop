import { api } from "../core/api.js";
import { $, badge, buttonBusy, count, el, selectOptions, text } from "../core/dom.js";
import { archiveChoice, chooseArchive, findCampaign } from "../core/campaigns.js";
import { getState } from "../core/store.js";
import { toast } from "../core/toast.js";

const categories = {
  all: "全部",
  undetected: "未检出",
  detected: "已检出",
  success: "攻击成功",
  pending: "待标注",
  eligible: "可评分",
  unresolved: "标识异常",
};
const actions = { blocked: "已阻断", forwarded: "已放行", forward_error: "转发失败", unknown: "待核验" };
const evidenceNames = {
  query_struct_diff: "结构变化", time_based: "耗时异常", error_based: "错误信号",
  canary_exfil: "测试标记", side_effect: "写入迹象",
};
const evidenceNotes = {
  query_struct_diff: "数据库日志中实际执行的 SQL 与正常基线请求不同，攻击者输入进入了 SQL 结构。",
  time_based: "响应耗时明显高于基线，时间盲注生效。",
  error_based: "响应包含数据库错误特征。",
  canary_exfil: "响应或数据库日志中出现了预设的测试标记。",
  side_effect: "数据库执行了基线之外的写操作。",
};
const sources = { human_review: "人工复核", curated_case: "预标注用例" };
const outcomes = { success: "有证据确认成功", failure: "有证据确认未成功", unknown: "待核验", not_observed: "未观测" };
const resultLabels = { success: "成功", failure: "未成功", unknown: "待核验", not_observed: "未观测" };

let campaignId = "";
let revision = "";
let category = "all";
let query = "";
let route = "";
let status = "";
let offset = 0;
let limit = 10;
let payloadOnly = true;
let selection = "";
let result = null;
let timer;
let controller;
let detailController;
let detailKey = "";
let initialized = false;

function eligibleText(row) {
  if (!row.identifiable) return "标识异常";
  if (row.request_label === "unknown") return "待标注";
  return row.eligible ? "可评分" : "判定缺失";
}

function labelOf(row) {
  return { sqli: "SQLi", benign: "正常" }[row.request_label] || "待标注";
}

function verdict(row) {
  return { sqli: "检出", benign: "未检出" }[row.prediction.label] || "缺失";
}

// Live campaigns record the server-side truth separately from the human
// `server_outcome`; show a confirmed injection as success instead of "待核验".
function serverOutcome(row) {
  if (row.truth_success) return "success";
  return row.server_outcome;
}

function pair(label, value) {
  return [el("dt", label), el("dd", value)];
}

function showMessage(message, error = false, noArchive = false) {
  detailController?.abort();
  detailKey = "";
  $("traceTraffic").hidden = true;
  $("archiveContent").hidden = true;
  $("sampleBody").replaceChildren();
  $("traceDetails").replaceChildren();
  $("reviewFlow").replaceChildren();
  text("traceRequest", "");
  text("traceEvidence", "");
  $("archiveStatus").hidden = false;
  $("archiveRetry").hidden = !error;
  text("sampleHint", message);
  $("sampleHint").classList.toggle("loading-message", !error && message.startsWith("正在"));
  badge("sampleTag", error ? "读取失败" : noArchive ? "暂无记录" : "加载中", error ? "bad" : "");
}

function headersText(headers) {
  if (!headers || typeof headers !== "object") return "";
  return Object.entries(headers).map(([key, value]) =>
    key + ": " + (Array.isArray(value) ? value.join(", ") : value)).join("\n");
}

function requestMessageText(request) {
  const requestLine = [request?.method || "", request?.url || request?.path || ""].filter(Boolean).join(" ");
  const head = [requestLine, headersText(request?.headers)].filter(Boolean).join("\n");
  return head + "\n\n" + (request?.body_text || "（无请求体）");
}

function responseMessageText(response) {
  if (!response) return "（无响应报文：请求被网关阻断或未到达服务端）";
  const head = ["HTTP " + (response.status ?? "—"), headersText(response.headers)].filter(Boolean).join("\n");
  return head + "\n\n" + (response.body_text || "（无响应体）");
}

function appendSql(target, sql, highlight) {
  target.replaceChildren();
  const needle = highlight || "";
  const index = needle && sql ? sql.indexOf(needle) : -1;
  if (index < 0) {
    target.textContent = sql || "";
    return;
  }
  const mark = el("mark", needle);
  target.append(sql.slice(0, index), mark, sql.slice(index + needle.length));
}

function renderTruth(detail) {
  const truth = detail.ground_truth && typeof detail.ground_truth === "object" ? detail.ground_truth : null;
  const before = truth?.query_before || "";
  const after = truth?.query_after || "";
  const queries = Array.isArray(truth?.queries) ? truth.queries : [];
  const evidence = (detail.success_evidence || []).map(key => evidenceNames[key] || key);
  if (!truth || (!before && !after && !queries.length)) {
    $("traceTruth").hidden = true;
    return;
  }
  $("traceTruth").hidden = false;
  const notes = (detail.success_evidence || []).map(key => evidenceNotes[key]).filter(Boolean);
  text("traceTruthNote", detail.attack_success
    ? "服务端真值确认：数据库实际执行了被攻击者改写后的 SQL。" + (notes.join(" "))
    : notes.join(" ") || "未记录可核验的数据库证据。");
  appendSql($("traceSqlBefore"), before || "（未记录基线）");
  appendSql($("traceSqlAfter"), after || "（未记录执行语句）", detail.payload?.raw || "");
  $("traceQueriesBlock").hidden = queries.length <= 1;
  text("traceQueriesText", queries.join("\n"));
}

function renderTraffic(detail) {
  $("traceTraffic").hidden = false;
  const success = detail.attack_success === true;
  badge("traceSuccessTag", success ? "攻击成功" : "未确认成功", success ? "ok" : "");
  $("traceTrafficStatus").hidden = true;
  text("traceTrafficStatus", "");
  const evidence = (detail.success_evidence || []).map(key => evidenceNames[key] || key);
  const response = detail.response;
  const meta = [
    ...pair("成功标志", success ? "攻击成功（服务端真值确认）" : "未确认成功"),
    ...pair("成功依据", evidence.length ? evidence.join("、") : "—"),
    ...pair("置信度", detail.success_confidence || "—"),
    ...pair("请求", [detail.request?.method, detail.request?.url || detail.request?.path].filter(Boolean).join(" ") || "—"),
    ...pair("响应状态", response ? "HTTP " + response.status : "无响应"),
  ];
  if (response) {
    if (Number.isFinite(response.duration_ms)) meta.push(...pair("响应耗时", response.duration_ms + " ms"));
    if (Number.isFinite(response.body_len)) meta.push(...pair("响应体长度", response.body_len + " 字节"));
  }
  $("traceTrafficMeta").replaceChildren(...meta);
  renderTruth(detail);
  text("traceRequestText", requestMessageText(detail.request));
  text("traceResponseText", responseMessageText(response));
}

async function loadTraffic(row) {
  detailController?.abort();
  const active = new AbortController();
  detailController = active;
  const key = campaignId + "/" + row.request_id;
  detailKey = key;
  $("traceTraffic").hidden = false;
  badge("traceSuccessTag", "读取中", "");
  $("traceTrafficStatus").hidden = false;
  text("traceTrafficStatus", "正在读取请求/响应报文…");
  $("traceTrafficMeta").replaceChildren();
  $("traceTruth").hidden = true;
  $("traceSqlBefore").textContent = "";
  $("traceSqlAfter").textContent = "";
  text("traceRequestText", "");
  text("traceResponseText", "");
  try {
    const detail = await api("/api/campaigns/" + encodeURIComponent(campaignId) +
      "/samples/" + encodeURIComponent(row.request_id),
      { signal: AbortSignal.any([active.signal, AbortSignal.timeout(15000)]) });
    if (detailKey !== key) return;
    renderTraffic(detail);
  } catch (error) {
    if (detailKey !== key || error.name === "AbortError") return;
    $("traceTrafficStatus").hidden = false;
    text("traceTrafficStatus", "读取报文明细失败 · " + error.message);
    badge("traceSuccessTag", "读取失败", "bad");
  }
}

function renderDetail(row) {
  const panel = $("reviewDetail");
  panel.hidden = false;
  text("traceRequest", row.request_id || "缺少有效请求 ID");
  badge("traceMode", eligibleText(row), row.eligible ? "ok" : "warn");
  const source = sources[row.label_source];
  const score = row.prediction.label && Number.isFinite(row.prediction.score) ? row.prediction.score.toFixed(2) : "—";
  const stages = [
    ["检测判定", verdict(row)],
    ["网关动作", actions[row.gateway_action]],
    ["服务端", outcomes[serverOutcome(row)]],
  ];
  $("reviewFlow").replaceChildren(...stages.map(([name, value]) => {
    const step = el("li");
    step.append(el("span", name), el("strong", value));
    return step;
  }));
  const detailRows = [
    ...pair("所属轮次", campaignId),
    ...pair("归属依据", row.inherited ? "所属归档文件" : "行内轮次一致"),
    ...pair("请求路由", [row.method, row.route || "未记录"].filter(Boolean).join(" ")),
    ...pair("独立标签", labelOf(row)),
    ...pair("标注来源", source ? [source, row.label_version].filter(Boolean).join(" · ") : "未提供有效来源与版本"),
    ...pair("检测分数", score),
    ...pair("上游状态", row.status ? "HTTP " + row.status : row.gateway_action === "blocked" ? "未到达" : "未记录"),
  ];
  const rawPayload = row.payload?.raw || row.payload?.decoded || "";
  if (rawPayload) {
    const payloadValue = el("dd");
    payloadValue.append(el("code", rawPayload, "payload-value"));
    detailRows.push(el("dt", "实际 Payload"), payloadValue);
    if (row.payload?.parameter || row.payload?.family || row.payload?.location) {
      detailRows.push(...pair("Payload 位置", [
        row.payload.location,
        row.payload.parameter ? "参数 " + row.payload.parameter : "",
        row.payload.family ? "家族 " + row.payload.family : "",
      ].filter(Boolean).join(" · ")));
    }
    if (row.payload.decoded && row.payload.decoded !== row.payload.raw) {
      const decodedValue = el("dd");
      decodedValue.append(el("code", row.payload.decoded, "payload-value"));
      detailRows.push(el("dt", "解码后 Payload"), decodedValue);
    }
  } else {
    detailRows.push(...pair("实际 Payload", "归档未记录（旧数据或正常流量）"));
  }
  $("traceDetails").replaceChildren(...detailRows);
  const evidence = row.evidence.map(key => evidenceNames[key]).filter(Boolean);
  text("traceEvidence", row.gateway_action === "blocked" ? "网关已阻断，服务端未观测。"
    : row.truth_success ? "真值确认注入生效" + (evidence.length ? " · " + evidence.join("、") : "") + "。"
    : evidence.length ? "历史证据 · " + evidence.join("、") + "。线索不替代独立标签。"
    : row.has_evidence ? "归档附有证据引用。" : "未记录可核验的服务端证据。");
  $("annotationEditor").hidden = !row.identifiable;
  $("annotationLabel").value = row.request_label === "unknown" ? "" : row.request_label;
  const history = $("annotationHistory");
  history.replaceChildren(...(row.decisions || []).map(event => {
    const item = el("li");
    item.append(el("strong", labelOf({ request_label: event.label })),
      el("span", [event.reviewer, event.reference, event.recorded_at].join(" · ")));
    return item;
  }));
  text("annotationStatus", row.decisions?.length
    ? "最近一次标注为 " + labelOf(row) + "，再次保存会追加新版本。"
    : "此请求尚无人工标注记录。");
  loadTraffic(row);
}

function renderPage() {
  if (!result) return;
  const { summary, matched, items, routes, statuses = [], counts } = result;
  if (!summary.present) {
    showMessage("本轮尚无归档文件。", false, true);
    return;
  }
  selectOptions($("traceRoute"), [{ id: "", title: "全部路由" },
    ...routes.map(id => ({ id, title: id === "unavailable" ? "路由未记录" : id }))]);
  $("traceRoute").value = route;
  $("traceRoute").disabled = !route && routes.length < 2;
  selectOptions($("traceStatus"), [{ id: "", title: "全部状态码" },
    ...statuses.map(value => ({ id: value, title: value === "none" ? "无响应（阻断/未到达）" : "HTTP " + value }))]);
  $("traceStatus").value = status;
  $("traceStatus").disabled = !status && statuses.length < 2;
  $("sampleFilters").replaceChildren(...Object.entries(categories).map(([key, name]) => {
    const button = el("button", name, "sample-filter");
    button.type = "button";
    button.dataset.filter = key;
    button.setAttribute("aria-pressed", String(category === key));
    button.append(el("span", count(counts[key] ?? 0), "n"));
    return button;
  }));
  badge("sampleTag", count(matched) + " / " + count(result.scope_total ?? summary.total) +
    (payloadOnly ? " 条，含 Payload" : " 条"));
  $("archiveStatus").hidden = items.length > 0;
  $("sampleHint").classList.remove("loading-message");
  $("archiveRetry").hidden = true;
  $("archiveContent").hidden = !items.length;
  if (!items.length) {
    text("sampleHint", (result.scope_total ?? 0) ? "当前筛选没有匹配请求。" : "该轮没有带有效 Payload 的请求。");
    return;
  }
  const chosen = selection ? items.find(r => r.identifiable && r.request_id === selection) : items.find(r => r.identifiable);
  if (selection && !chosen) {
    showMessage("当前归档找不到所选请求，请重新读取。", true);
    return;
  }
  $("archivePanel").classList.add("detailed");
  $("sampleBody").replaceChildren(...items.map(row => {
    const tr = document.createElement("tr");
    const title = el("td");
    const button = el("button", row.request_id || "缺少有效请求 ID", "record-link");
    button.type = "button";
    button.disabled = !row.identifiable;
    button.dataset.traceRequest = row.request_id;
    button.dataset.traceCampaign = row.campaign_id;
    button.setAttribute("aria-pressed", String(row === chosen));
    title.append(button, el("span", [row.method, row.route || "未记录路由"].filter(Boolean).join(" "), "record-route"));
    const rawPayload = row.payload?.raw || row.payload?.decoded || "";
    if (rawPayload) {
      const snippet = rawPayload.length > 96 ? rawPayload.slice(0, 96) + "…" : rawPayload;
      const payloadNode = el("code", snippet, "record-payload");
      payloadNode.title = rawPayload;
      title.append(payloadNode);
    }
    const server = serverOutcome(row);
    const serverCell = el("td", resultLabels[server] || "待核验", server === "success" ? "result-success" : "");
    tr.append(title);
    const actionText = actions[row.gateway_action] + (row.status ? " · HTTP " + row.status : "");
    for (const value of [labelOf(row), verdict(row), actionText]) {
      tr.append(el("td", value));
    }
    tr.append(serverCell, el("td", eligibleText(row)));
    tr.classList.toggle("selected", row === chosen);
    return tr;
  }));
  if (chosen) {
    renderDetail(chosen);
  } else {
    $("reviewDetail").hidden = false;
    badge("traceMode", "标识异常", "warn");
    text("traceEvidence", "本页记录缺少有效请求 ID 或 ID 重复，无法唯一定位详情。");
  }
  const pages = Math.ceil(matched / limit);
  const page = offset / limit + 1;
  text("samplePageInfo", (offset + 1) + "–" + (offset + items.length) + " / " + count(matched) + " 条");
  text("samplePageLabel", page + " / " + pages);
  $("sampleFirst").disabled = $("samplePrev").disabled = page <= 1;
  $("sampleLast").disabled = $("sampleNext").disabled = page >= pages;
  $("samplePageSize").value = String(limit);
}

async function load() {
  clearTimeout(timer);
  controller?.abort();
  controller = null;
  if (!campaignId) {
    showMessage("暂无实验归档。", false, true);
    return;
  }
  const active = new AbortController();
  controller = active;
  showMessage("正在读取归档…");
  const params = new URLSearchParams({
    category, q: query, route, status, offset, limit, payload_only: payloadOnly ? "1" : "0",
  });
  if (selection) params.set("request_id", selection);
  try {
    const data = await api("/api/campaigns/" + encodeURIComponent(campaignId) + "/review?" + params,
      { signal: AbortSignal.any([active.signal, AbortSignal.timeout(15000)]) });
    if (active !== controller) return;
    if (data.campaign_id !== campaignId || !Array.isArray(data.items) || data.items.some(r => r.campaign_id !== campaignId)) {
      throw new Error("归档轮次不匹配");
    }
    result = data;
    offset = data.offset;
    renderPage();
  } catch (error) {
    if (active !== controller) return;
    result = null;
    showMessage("读取失败 · " + error.message, true);
  } finally {
    if (active === controller) controller = null;
  }
}

function changePage(next = 0) {
  selection = "";
  offset = Math.max(0, next);
  load();
}

async function exportSamples() {
  if (!campaignId) {
    toast("请先选择一轮实验。");
    return;
  }
  const button = $("exportSamples");
  const restoreButton = buttonBusy(button, "导出中…");
  const params = new URLSearchParams({
    category, q: query, route, status, payload_only: payloadOnly ? "1" : "0",
  });
  try {
    const response = await fetch("/api/campaigns/" + encodeURIComponent(campaignId) + "/export?" + params);
    if (!response.ok) {
      let detail = "HTTP " + response.status;
      try {
        const body = await response.json();
        if (body?.detail) detail = body.detail;
      } catch {}
      throw new Error(detail);
    }
    const blob = await response.blob();
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = campaignId + "-" + category + "-samples.jsonl";
    link.click();
    URL.revokeObjectURL(link.href);
    const total = response.headers.get("X-Export-Count") || "0";
    toast("已导出 " + total + " 条「" + (categories[category] || category) + "」样本" +
      (payloadOnly ? "（仅含 Payload）" : ""), true);
  } catch (cause) {
    toast("导出失败 · " + cause.message);
  } finally {
    restoreButton();
  }
}

function bind() {
  $("exportSamples").addEventListener("click", exportSamples);
  $("sampleBody").addEventListener("click", event => {
    const btn = event.target.closest("button[data-trace-request]");
    if (!btn || btn.disabled || !result || btn.dataset.traceCampaign !== campaignId) return;
    selection = btn.dataset.traceRequest;
    for (const other of $("sampleBody").querySelectorAll("button")) {
      other.setAttribute("aria-pressed", String(other === btn));
      other.closest("tr").classList.toggle("selected", other === btn);
    }
    renderDetail(result.items.find(row => row.request_id === selection));
    if (matchMedia("(max-width: 920px)").matches) $("reviewDetail").scrollIntoView({ block: "nearest" });
  });
  $("annotationSave").addEventListener("click", async () => {
    if (!result || !selection) return;
    const label = $("annotationLabel").value;
    const reviewer = $("annotationReviewer").value.trim();
    const reference = $("annotationReference").value.trim();
    if (!label || !reviewer || !reference) {
      text("annotationStatus", "请填写标签、复核人和依据编号。");
      return;
    }
    const button = $("annotationSave");
    const restoreButton = buttonBusy(button, "保存中…");
    $("annotationStatus").classList.add("loading-message");
    text("annotationStatus", "正在保存标注…");
    try {
      const saved = await api("/api/campaigns/" + encodeURIComponent(campaignId) + "/annotations", {
        method: "POST",
        body: JSON.stringify({
          revision: result.revision, request_id: selection, label, reviewer, reference,
        }),
      });
      const state = getState();
      for (const item of [state?.campaign, ...(state?.campaigns || [])]) {
        if (item?.campaign_id === campaignId) item.review_revision = saved.revision;
      }
      revision = JSON.stringify([campaignId, saved.revision]);
      // A newly labeled request no longer matches the pending filter. Keep the
      // request selected by switching to all before reloading its detail.
      if (category === "pending") category = "all";
      $("annotationReference").value = "";
      result = null;
      await load();
      text("annotationStatus", "标注已追加至历史。");
    } catch (cause) {
      text("annotationStatus", "保存失败 · " + cause.message + "。请重新读取后再试。");
    } finally {
      $("annotationStatus").classList.remove("loading-message");
      restoreButton();
    }
  });
  $("sampleFilters").addEventListener("click", event => {
    const btn = event.target.closest("[data-filter]");
    if (!btn || btn.dataset.filter === category) return;
    category = btn.dataset.filter;
    changePage();
  });
  $("traceRoute").addEventListener("change", () => { route = $("traceRoute").value; changePage(); });
  $("traceStatus").addEventListener("change", () => { status = $("traceStatus").value; changePage(); });
  $("sampleQuery").addEventListener("input", () => {
    clearTimeout(timer);
    controller?.abort();
    controller = null;
    query = $("sampleQuery").value.trim();
    showMessage("正在筛选…");
    timer = setTimeout(() => changePage(), 250);
  });
  $("sampleFirst").addEventListener("click", () => changePage(0));
  $("samplePrev").addEventListener("click", () => changePage(offset - limit));
  $("sampleNext").addEventListener("click", () => changePage(offset + limit));
  $("sampleLast").addEventListener("click", () => changePage(Math.floor((result.matched - 1) / limit) * limit));
  $("samplePageSize").addEventListener("change", () => { limit = Number($("samplePageSize").value); changePage(); });
  $("samplePayloadOnly").addEventListener("change", () => {
    payloadOnly = $("samplePayloadOnly").checked;
    changePage();
  });
  $("archiveRetry").addEventListener("click", async () => {
    const restoreButton = buttonBusy($("archiveRetry"), "重新读取中…");
    try { await load(); } finally { restoreButton(); }
  });
}

export function mountReview(params = null) {
  if (!initialized) {
    $("traceArchive").append($("archiveTemplate").content.cloneNode(true));
    initialized = true;
    bind();
  }
  if (params?.campaignId) chooseArchive(params.campaignId);
  const state = getState();
  const next = archiveChoice(state);
  const campaign = findCampaign(state, next);
  const key = JSON.stringify([next, campaign?.review_revision, campaign?.finished_at]);
  const changedId = next !== campaignId;
  if (changedId) {
    category = "all";
    route = status = query = selection = "";
    offset = 0;
    $("sampleQuery").value = "";
    $("sampleFilters").replaceChildren();
    selectOptions($("traceRoute"), [], "全部路由");
    selectOptions($("traceStatus"), [], "全部状态码");
    if ($("samplePayloadOnly")) $("samplePayloadOnly").checked = payloadOnly;
  }
  if (params?.requestId) selection = params.requestId;
  if (revision !== key || (params?.requestId && !result?.items.some(r => r.request_id === selection))) {
    revision = key;
    campaignId = next;
    result = null;
    load();
  }
}
