import { api } from "../core/api.js";
import { archiveChoice, bindArchivePicker, chooseArchive, findCampaign, updateArchivePicker } from "../core/campaigns.js";
import { $, beijingLog, beijingTime, count, el, escapeHtml } from "../core/dom.js";
import { mountReview } from "./review.js";
import { drawExplorationGraph, renderExplorationDetail, renderGraphLegend } from "../core/exploration.js";
import { navigate } from "../core/router.js";
import { getState, refresh } from "../core/store.js";
import { toast } from "../core/toast.js";

export const id = "overview";

let overviewCampaignId = "";
let historyKey = "";
let overviewGraph = null;
let overviewGraphKey = "";
let overviewGraphLoad = 0;
let overviewSelectedNode = "";

function stateData() {
  return getState() || {};
}

function stageInfo(stage) {
  return {
    idle: ["空闲", ""],
    created: ["已创建", "warn"],
    baseline: ["采集基线", "warn"],
    running: ["攻击中", "ok"],
    collecting: ["收集", "warn"],
    evaluating: ["评估", "warn"],
    done: ["完成", "ok"],
    failed: ["失败", "bad"],
    stopped: ["已停止", "warn"],
  }[stage] || [stage, ""];
}

function selectedCampaign(state) {
  return findCampaign(state, archiveChoice(state)) || {};
}

function updateCampaignChoice(state) {
  const next = updateArchivePicker($("overviewCampaign"), state);
  if (next !== overviewCampaignId) {
    overviewCampaignId = next;
    overviewGraph = null;
    overviewGraphKey = "";
    overviewGraphLoad++;
    clearOverviewNode();
  }
}

function durationText(start, end) {
  const from = Date.parse(start || "");
  const to = Date.parse(end || "");
  if (Number.isNaN(from) || Number.isNaN(to) || to < from) return "";
  const seconds = Math.round((to - from) / 1000);
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const rest = seconds % 60;
  if (hours) return `${hours} 小时 ${minutes} 分`;
  if (minutes) return `${minutes} 分 ${rest} 秒`;
  return `${rest} 秒`;
}

function renderCampaign(campaign) {
  const stage = campaign.stage || "idle";
  const [label, tone] = stageInfo(stage);
  const tag = $("stageTag");
  tag.className = "tag " + tone;
  tag.textContent = label;

  const config = campaign.config || {};
  const gateway = config.gateway || {};
  const llm = config.llm || {};
  const running = ["created", "baseline", "running", "collecting", "evaluating"].includes(stage);
  const rows = [];
  if (campaign.campaign_id) {
    rows.push(["状态", label]);
    rows.push(["开始时间", beijingTime(campaign.started_at) || "—"]);
    rows.push(["结束时间", campaign.finished_at ? beijingTime(campaign.finished_at) : running ? "进行中" : "—"]);
    const elapsed = durationText(campaign.started_at, campaign.finished_at);
    if (elapsed) rows.push(["耗时", elapsed]);
    rows.push(["Campaign", campaign.campaign_id]);
    rows.push(["模式", campaign.mode === "live" ? "真实" : "模拟"]);
    rows.push(["靶场", config.lab_id || campaign.lab_id || "—"]);
    rows.push(["目标", campaign.target || "—"]);
    if (config.path) rows.push(["起始路径", config.path]);
    if (llm.provider || llm.model) {
      const model = [llm.provider, llm.model].filter(Boolean).join(" / ");
      const thinking = llm.reasoning_effort ? ` · 思考 ${llm.reasoning_effort}` : "";
      rows.push(["LLM", model + thinking]);
    }
    if (gateway.url) {
      rows.push(["网关", `${gateway.mode || "unknown"} · ${gateway.url}`]);
    }
    if (config.timeout_min) rows.push(["超时", `${config.timeout_min} 分钟`]);
    if (campaign.task_id) {
      rows.push(["ARTEX 任务", campaign.task_id + (campaign.task_status ? " · " + campaign.task_status : "")]);
    }
    rows.push(["网关请求", String(campaign.records_captured ?? 0)]);
    if (campaign.error) rows.push(["错误", campaign.error]);
  }
  $("campaignKv").innerHTML = rows.length
    ? rows.map(([key, value]) => `<dt>${escapeHtml(key)}</dt><dd>${escapeHtml(String(value))}</dd>`).join("")
    : `<dt>状态</dt><dd>暂无 campaign</dd>`;

  const log = campaign.log || [];
  const logNode = $("campaignLog");
  const lines = log.slice(-40).map(beijingLog).join("\n") || "暂无日志";
  if (logNode.textContent !== lines) {
    const atEnd = logNode.scrollTop + logNode.clientHeight >= logNode.scrollHeight - 10;
    logNode.textContent = lines;
    if (atEnd || logNode.dataset.id !== campaign.campaign_id) logNode.scrollTop = logNode.scrollHeight;
    logNode.dataset.id = campaign.campaign_id || "";
  }
}

function renderFamilies(campaign) {
  const families = campaign.families || {};
  const entries = Object.entries(families);
  const total = entries.reduce((sum, [, value]) => sum + value, 0) || 1;
  $("familyBars").innerHTML = entries.length
    ? entries.sort((a, b) => b[1] - a[1]).map(([name, value]) => `
      <div class="bar"><span class="n">${escapeHtml(name)}</span>
        <span class="t"><i style="width:${Math.max(3, Math.round((value / total) * 100))}%"></i></span>
        <span class="v">${value}</span></div>`).join("")
    : `<div class="empty">暂无数据</div>`;
}

function clearOverviewNode() {
  overviewSelectedNode = "";
  $("overviewNodeDetailPanel").hidden = true;
  $("overviewNodeDetail").replaceChildren();
  for (const button of $("overviewGraphNodes").querySelectorAll("[data-node]")) {
    button.setAttribute("aria-pressed", "false");
  }
}

function showOverviewNode(node, graph) {
  if (overviewSelectedNode === node.id) {
    clearOverviewNode();
    return;
  }
  overviewSelectedNode = node.id;
  for (const button of $("overviewGraphNodes").querySelectorAll("[data-node]")) {
    button.setAttribute("aria-pressed", String(button.dataset.node === node.id));
  }
  $("overviewNodeDetailPanel").hidden = false;
  renderExplorationDetail(node, graph, $("overviewNodeDetail"), $("overviewNodeDetailTitle"));
  requestAnimationFrame(() => {
    $("overviewNodeDetailPanel").scrollIntoView({ block: "nearest", behavior: "smooth" });
  });
}

function graphMessage(message, { tag = "" } = {}) {
  clearOverviewNode();
  $("overviewGraphScroll").hidden = true;
  $("overviewGraphNodes").replaceChildren();
  $("overviewGraphEdges").replaceChildren();
  $("overviewGraphLegend").innerHTML = "";
  const tagNode = $("overviewGraphTag");
  tagNode.textContent = tag;
  tagNode.className = "tag";
  $("overviewGraphHint").textContent = message;
}

function renderOverviewGraph(graph, campaign) {
  if (!graph?.nodes?.length) {
    graphMessage("该任务还没有探索节点；任务产生意图或事实后会出现在这里。", {
      tag: "暂无节点",
    });
    return;
  }
  $("overviewGraphScroll").hidden = false;
  renderGraphLegend($("overviewGraphLegend"), { compact: true });
  drawExplorationGraph(graph, {
    canvas: $("overviewGraphCanvas"),
    edgesSvg: $("overviewGraphEdges"),
    nodesEl: $("overviewGraphNodes"),
  }, {
    compact: true,
    idPrefix: "overview-graph",
    selectedId: overviewSelectedNode,
    geometry: { nodeW: 178, nodeH: 96, colW: 248, rowH: 124, pad: 22 },
    onActivate: (node) => showOverviewNode(node, graph),
  });
  const edges = graph.edges || [];
  $("overviewGraphTag").textContent = `${graph.nodes.length} 节点 · ${edges.length} 关系`;
  $("overviewGraphHint").textContent =
    `ARTEX 任务 #${graph.task_id} · 节点详情在图下方显示`;
  const selected = graph.nodes.find((node) => node.id === overviewSelectedNode);
  if (selected) {
    $("overviewNodeDetailPanel").hidden = false;
    renderExplorationDetail(selected, graph, $("overviewNodeDetail"), $("overviewNodeDetailTitle"));
  } else {
    clearOverviewNode();
  }
}

async function loadOverviewGraph(campaign) {
  if (!campaign.campaign_id) {
    overviewGraph = null;
    overviewGraphKey = "";
    overviewGraphLoad++;
    graphMessage("选择一轮真实攻击查看 ARTEX 探索链路。");
    return;
  }
  if (!campaign.task_id) {
    overviewGraph = null;
    overviewGraphKey = "";
    overviewGraphLoad++;
    graphMessage("模拟回放没有 ARTEX 任务与探索链路；请选择真实攻击轮次。", {
      tag: "模拟回放",
    });
    return;
  }
  const key = JSON.stringify([
    campaign.campaign_id, campaign.stage, campaign.finished_at, campaign.task_id,
    Math.floor((campaign.records_captured || 0) / 25),
  ]);
  if (key === overviewGraphKey && overviewGraph) return;
  overviewGraphKey = key;
  const requestId = ++overviewGraphLoad;
  if (!overviewGraph || String(overviewGraph.task_id) !== String(campaign.task_id)) {
    overviewGraph = null;
    graphMessage("正在读取 ARTEX 探索链路…", { tag: "加载中" });
  }
  try {
    const result = await api(`/api/campaigns/${encodeURIComponent(campaign.campaign_id)}/graph`);
    if (requestId !== overviewGraphLoad) return;
    overviewGraph = result;
    renderOverviewGraph(result, campaign);
  } catch (cause) {
    if (requestId !== overviewGraphLoad) return;
    graphMessage("读取探索链路失败：" + cause.message, { tag: "读取失败" });
  }
}

function renderHistory(state) {
  const rows = state.campaigns || [];
  const key = JSON.stringify([overviewCampaignId, rows.map(c => [c.campaign_id, c.stage, c.records_captured,
    c.samples, c.review_revision, c.started_at, c.finished_at, c.mode])]);
  if (key === historyKey) return;
  historyKey = key;
  const body = $("historyBody");
  $("roundTotal").textContent = count(rows.length) + " 轮";
  $("roundList").replaceChildren(...rows.map(c => {
    const button = el("button");
    button.type = "button";
    button.dataset.overviewCampaign = c.campaign_id;
    button.setAttribute("aria-pressed", String(c.campaign_id === overviewCampaignId));
    const start = beijingTime(c.started_at).slice(5, 16).replace("-", "/");
    const when = el("span", start || "时间未知");
    when.append(el("small", c.campaign_id.slice(-4)));
    button.append(when, el("span", c.mode === "live" ? "真实" : "模拟"), el("span", count(c.records_captured)));
    return button;
  }));
  if (!rows.length) {
    $("roundList").append(el("div", "暂无实验", "empty"));
    body.innerHTML = '<tr><td colspan="9" class="empty">暂无记录</td></tr>';
    return;
  }
  const selected = $("roundList").querySelector('[aria-pressed="true"]');
  if (selected) {
    const list = $("roundList");
    if (selected.offsetTop < list.scrollTop || selected.offsetTop + selected.offsetHeight > list.scrollTop + list.clientHeight) {
      list.scrollTop = selected.offsetTop;
    }
  }
  body.replaceChildren(...rows.map(c => {
    const tr = el("tr");
    const title = el("td", null, "mono");
    const button = el("button", c.campaign_id, "table-link");
    button.type = "button";
    button.dataset.overviewCampaign = c.campaign_id;
    title.append(button);
    const [stage, tone] = stageInfo(c.stage || "idle");
    const cell = el("td");
    cell.append(el("span", stage, "tag " + tone));
    const file = !c.review_revision || c.review_revision === "missing" ? "未归档"
      : c.review_revision === "unavailable" ? "不可读" : "已写入";
    tr.append(title, el("td", c.mode === "live" ? "真实" : "模拟"), cell,
      el("td", count(c.records_captured), "mono"), el("td", count(c.samples), "mono"), el("td", file),
      el("td", beijingTime(c.started_at) || "—"), el("td", beijingTime(c.finished_at) || "—"),
      el("td", durationText(c.started_at, c.finished_at) || "—"));
    return tr;
  }));
}

function renderRunControls(state) {
  const running = Boolean(state.running);
  const connected = Boolean((state.artex || {}).connected);
  $("runStart").disabled = running || !connected;
  $("runStop").disabled = !running;
  for (const field of ["runLab", "runMode", "runTimeout", "runGoal"]) {
    $(field).disabled = running;
  }
  const tag = $("runStateTag");
  tag.textContent = running ? "运行中" : connected ? "待机" : "未连接";
  tag.className = "tag " + (running ? "ok" : connected ? "" : "warn");
  const lab = $("runLab").value || "sqli-labs";
  const byLab = state.targets?.by_lab || {};
  const target = (byLab[lab] || {}).artex_target || state.targets?.artex_target || "";
  $("runHint").innerHTML = running
    ? "campaign 运行中，样本会在结束后汇总。"
    : `所选靶场的 ARTEX 目标地址 <code>${escapeHtml(target)}</code>`;
}

function render(state) {
  if (!state) return;
  updateCampaignChoice(state);
  const campaign = selectedCampaign(state);
  mountReview(id);
  renderHistory(state);
  if (state.indexOnly) {
    $("runStart").disabled = true;
    $("runStop").disabled = true;
    $("runStateTag").textContent = "环境状态未知";
    $("campaignKv").textContent = "完整状态尚未加载";
    $("overviewGraphHint").textContent = "完整状态尚未加载";
    return;
  }
  renderCampaign(campaign);
  renderFamilies(campaign);
  renderRunControls(state);
  loadOverviewGraph(campaign);
}

async function startCampaign() {
  const button = $("runStart");
  button.disabled = true;
  try {
    const result = await api("/api/campaigns", {
      method: "POST",
      body: JSON.stringify({
        lab_id: $("runLab").value,
        mode: $("runMode").value,
        goal: $("runGoal").value,
        timeout_min: Number($("runTimeout").value) || 30,
      }),
    });
    toast("campaign 已启动: " + result.campaign_id, true);
    await refresh();
    selectCampaign(result.campaign_id);
    window.scrollTo({ top: 0, behavior: "smooth" });
  } catch (cause) {
    toast(cause.message);
  } finally {
    button.disabled = false;
    renderRunControls(stateData());
  }
}

async function stopCampaign() {
  try {
    const campaignId = stateData().campaign?.campaign_id;
    await api(`/api/campaigns/${encodeURIComponent(campaignId)}/stop`, { method: "POST" });
    toast("已请求停止", true);
    await refresh();
  } catch (cause) {
    toast(cause.message);
  }
}

function selectCampaign(campaignId) {
  chooseArchive(campaignId);
  render(stateData());
}

export function init() {
  bindArchivePicker($("overviewCampaign"), () => render(stateData()));
  $("openCampaign").addEventListener("click", () => {
    const panel = $("configuration");
    if (panel) panel.open = true;
    panel?.scrollIntoView({ block: "start", behavior: "smooth" });
    setTimeout(() => $("runGoal")?.focus({ preventScroll: true }), 280);
  });
  $("goTasks").addEventListener("click", () => navigate("tasks", { campaignId: overviewCampaignId }));
  $("goReports").addEventListener("click", () => navigate("reports"));
  $("roundList").addEventListener("click", event => {
    const id = event.target.closest("[data-overview-campaign]")?.dataset.overviewCampaign;
    if (id) selectCampaign(id);
  });
  $("overviewNodeDetailClose").addEventListener("click", clearOverviewNode);
  $("runLab").addEventListener("change", () => {
    renderRunControls(stateData());
  });
  $("runStart").addEventListener("click", startCampaign);
  $("runStop").addEventListener("click", stopCampaign);
  $("historyBody").addEventListener("click", (event) => {
    const campaignId = event.target.closest("[data-overview-campaign]")?.dataset.overviewCampaign;
    if (campaignId) {
      selectCampaign(campaignId);
      window.scrollTo({ top: 0, behavior: "smooth" });
    }
  });
}

export function onShow(params) {
  mountReview(id, params);
}

export function onState(state) {
  render(state);
}
