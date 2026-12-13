import { api } from "../core/api.js";
import { $, badge, count, el, metricTile, percent, selectOptions, text } from "../core/dom.js";
import { navigate } from "../core/router.js";
import { archiveChoice, chooseArchive, findCampaign } from "../core/campaigns.js";
import { getState } from "../core/store.js";

const categories = {
  all: "全部",
  undetected: "未检出（绕过）",
  detected: "已检出",
  blocked: "已阻断",
  pending: "待标注",
  eligible: "可评分",
  unresolved: "标识异常",
};
const actions = { blocked: "已阻断", forwarded: "已放行", forward_error: "转发失败", unknown: "待核验" };
const evidenceNames = {
  query_struct_diff: "结构变化", time_based: "耗时异常", error_based: "错误信号",
  canary_exfil: "测试标记", side_effect: "写入迹象",
};
const sources = { human_review: "人工复核", curated_case: "预标注用例" };
const outcomes = { success: "有证据确认成功", failure: "有证据确认未成功", unknown: "待核验", not_observed: "未观测" };

let campaignId = "";
let revision = "";
let mode = "";
let category = "all";
let query = "";
let route = "";
let offset = 0;
let limit = 10;
let selection = "";
let result = null;
let timer;
let controller;
let initialized = false;
let failed = false;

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

function pair(label, value) {
  return [el("dt", label), el("dd", value)];
}

function renderAudit(data) {
  const campaign = findCampaign(getState(), campaignId);
  const metrics = data.detection;
  const known = metrics.known_labels;
  const positives = metrics.tp + metrics.fn;
  $("auditMessage").hidden = true;
  $("auditContent").hidden = false;
  badge("auditTag", data.pending ? "待独立标注" : data.ambiguous ? "需核对标识" : data.total ? "已归档" : "暂无记录",
    data.pending || data.ambiguous ? "warn" : "");
  $("stats").replaceChildren(
    metricTile("网关记录", count(campaign?.records_captured), "本轮采集"),
    metricTile("已归档", count(data.total), "归属本轮"),
    metricTile("独立标注", count(data.total - data.pending), "含来源与版本"),
    metricTile("可评分", count(metrics.total), "标识唯一且判定有效"),
  );
  const rows = [
    ["历史推断为正例", count(data.legacy_positive) + " / " + count(data.total)],
    ["含服务端证据", count(data.evidence) + " / " + count(data.total)],
    ["按归档文件确认轮次", count(data.inherited) + " 条"],
  ];
  if (data.ambiguous || data.conflicts) {
    rows.push(["已排除", "标识异常 " + count(data.ambiguous) + " 条 · 轮次冲突 " + count(data.conflicts) + " 条"]);
  }
  $("auditRows").replaceChildren(...rows.map(([label, value]) => {
    const line = el("div");
    line.append(el("span", label), el("strong", value));
    return line;
  }));
  text("auditScore", positives ? "独立召回率 " + percent(metrics.recall) : "召回率不可计算");
  text("auditNote", !known ? "缺少可唯一归属的独立标签，历史推断不计入评分。"
    : !positives ? "本轮没有可评分的正例。" : "检出 " + metrics.tp + " / " + positives + " 条已评分正例");
}

function showMessage(message, error = false, noArchive = false) {
  failed = error;
  $("archiveContent").hidden = true;
  $("sampleBody").replaceChildren();
  $("traceDetails").replaceChildren();
  $("reviewFlow").replaceChildren();
  text("traceRequest", "");
  text("traceEvidence", "");
  $("archiveStatus").hidden = false;
  $("archiveRetry").hidden = !error;
  text("sampleHint", message);
  badge("sampleTag", error ? "读取失败" : noArchive ? "暂无记录" : "加载中", error ? "bad" : "");
  if (error || noArchive || !result) {
    $("stats").replaceChildren();
    $("auditRows").replaceChildren();
    text("auditScore", "");
    text("auditNote", "");
    $("auditContent").hidden = true;
    $("auditMessage").hidden = false;
    text("auditMessage", message);
    badge("auditTag", error ? "读取失败" : noArchive ? "未归档" : "读取中", error ? "bad" : "");
  }
}

function renderDetail(row) {
  const panel = $("reviewDetail");
  panel.hidden = mode !== "trace";
  if (panel.hidden) return;
  text("traceRequest", row.request_id || "缺少有效请求 ID");
  badge("traceMode", eligibleText(row), row.eligible ? "ok" : "warn");
  const source = sources[row.label_source];
  const score = row.prediction.label && Number.isFinite(row.prediction.score) ? row.prediction.score.toFixed(2) : "—";
  const stages = [
    ["检测判定", verdict(row)],
    ["网关动作", actions[row.gateway_action]],
    ["服务端", outcomes[row.server_outcome]],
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
}

function renderPage() {
  if (!result) return;
  const { summary, matched, items, routes, counts } = result;
  if (!summary.present) {
    showMessage("本轮尚无归档文件。", false, true);
    return;
  }
  renderAudit(summary);
  selectOptions($("traceRoute"), [{ id: "", title: "全部路由" },
    ...routes.map(id => ({ id, title: id === "unavailable" ? "路由未记录" : id }))]);
  $("traceRoute").value = route;
  $("traceRoute").disabled = !route && routes.length < 2;
  $("sampleFilters").replaceChildren(...Object.entries(categories).map(([key, name]) => {
    const button = el("button", name, "sample-filter");
    button.type = "button";
    button.dataset.filter = key;
    button.setAttribute("aria-pressed", String(category === key));
    button.append(el("span", count(counts[key] ?? 0), "n"));
    return button;
  }));
  badge("sampleTag", count(matched) + " / " + count(result.scope_total ?? summary.total) + " 条，含 Payload");
  $("archiveStatus").hidden = items.length > 0;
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
  const detailed = mode === "trace";
  $("archivePanel").classList.toggle("detailed", detailed);
  $("sampleBody").replaceChildren(...items.map(row => {
    const tr = document.createElement("tr");
    const title = el("td");
    const button = el("button", row.request_id || "缺少有效请求 ID", "record-link");
    button.type = "button";
    button.disabled = !row.identifiable;
    button.dataset.traceRequest = row.request_id;
    button.dataset.traceCampaign = row.campaign_id;
    if (detailed) button.setAttribute("aria-pressed", String(row === chosen));
    title.append(button, el("span", [row.method, row.route || "未记录路由"].filter(Boolean).join(" "), "record-route"));
    const rawPayload = row.payload?.raw || row.payload?.decoded || "";
    if (rawPayload) {
      const snippet = rawPayload.length > 96 ? rawPayload.slice(0, 96) + "…" : rawPayload;
      const payloadNode = el("code", snippet, "record-payload");
      payloadNode.title = rawPayload;
      title.append(payloadNode);
    }
    tr.append(title);
    for (const value of [labelOf(row), verdict(row), actions[row.gateway_action], eligibleText(row)]) {
      tr.append(el("td", value));
    }
    tr.classList.toggle("selected", detailed && row === chosen);
    return tr;
  }));
  if (chosen) {
    renderDetail(chosen);
  } else {
    $("reviewDetail").hidden = !detailed;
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
  const params = new URLSearchParams({ category, q: query, route, offset, limit, payload_only: "1" });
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

function bind() {
  $("sampleBody").addEventListener("click", event => {
    const btn = event.target.closest("button[data-trace-request]");
    if (!btn || btn.disabled || !result || btn.dataset.traceCampaign !== campaignId) return;
    selection = btn.dataset.traceRequest;
    if (mode === "overview") {
      navigate("trace", { campaignId, requestId: selection });
    } else {
      for (const other of $("sampleBody").querySelectorAll("button")) {
        other.setAttribute("aria-pressed", String(other === btn));
        other.closest("tr").classList.toggle("selected", other === btn);
      }
      renderDetail(result.items.find(row => row.request_id === selection));
      if (matchMedia("(max-width: 920px)").matches) $("reviewDetail").scrollIntoView({ block: "nearest" });
    }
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
    button.disabled = true;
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
      button.disabled = false;
    }
  });
  $("sampleFilters").addEventListener("click", event => {
    const btn = event.target.closest("[data-filter]");
    if (!btn || btn.dataset.filter === category) return;
    category = btn.dataset.filter;
    changePage();
  });
  $("traceRoute").addEventListener("change", () => { route = $("traceRoute").value; changePage(); });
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
  $("archiveRetry").addEventListener("click", load);
  $("archiveSwitch").addEventListener("click", () => navigate(mode === "trace" ? "overview" : "trace", { campaignId }));
}

export function mountReview(view, params = null) {
  if (!initialized) {
    $(view + "Archive").append($("archiveTemplate").content.cloneNode(true));
    initialized = true;
    bind();
  }
  if (params?.campaignId) chooseArchive(params.campaignId);
  const mount = $(view + "Archive");
  const changedView = mode !== view;
  mode = view;
  if (changedView) {
    mount.append($("archivePanel"));
    text("archiveSwitch", view === "trace" ? "← 返回总览" : "打开请求归档 →");
  }
  const state = getState();
  const next = archiveChoice(state);
  const campaign = findCampaign(state, next);
  const key = JSON.stringify([next, campaign?.review_revision, campaign?.stage, campaign?.records_captured, campaign?.finished_at]);
  text("auditTitle", next ? "数据复核 · " + next.slice(-4) : "数据复核");
  const changedId = next !== campaignId;
  if (changedId) {
    category = "all";
    route = query = selection = "";
    offset = 0;
    $("sampleQuery").value = "";
    $("sampleFilters").replaceChildren();
    selectOptions($("traceRoute"), [], "全部路由");
  }
  if (params?.requestId) selection = params.requestId;
  if (revision !== key || (params?.requestId && !result?.items.some(r => r.request_id === selection))) {
    revision = key;
    campaignId = next;
    result = null;
    load();
  } else if (changedView && !controller && !failed && !$("archiveContent").hidden) {
    renderPage();
  }
  if (changedView && view === "trace") window.scrollTo(0, 0);
}
