import { api } from "../core/api.js";
import { archiveChoice, chooseArchive, findCampaign, updateArchivePicker } from "../core/campaigns.js";
import { $, badge, beijingLog, beijingTime, buttonBusy, count, el, escapeHtml, metricTile, text } from "../core/dom.js";
import { drawExplorationGraph, renderExplorationDetail, renderGraphLegend } from "../core/exploration.js";
import { navigate } from "../core/router.js";
import { getState, refreshCampaign } from "../core/store.js";
import { toast } from "../core/toast.js";

export const id = "overview";

let overviewCampaignId = "";
let historyKey = "";
let historyLoadKey = "";
let historyPage = 0;
let historyPageSize = 10;
let historyRows = [];
let historyTotal = 0;
let historyRequest = 0;
let historyLoading = false;
let historyError = "";
let historicalSelection = null;
let artexStatsKey = "";
let artexStatsData = null;
let artexStatsError = "";
let artexStatsLoading = false;
let artexStatsRequest = 0;
let artexStatsAt = 0;
let overviewGraph = null;
const overviewGraphCache = new Map();
let overviewGraphKey = "";
let overviewGraphErrorKey = "";
let overviewGraphPendingKey = "";
let overviewGraphLoad = 0;
let overviewGraphTimer = null;
let overviewGraphTimerCampaign = "";
let overviewSelectedNode = "";
let liveData = null;
let liveCategory = "all";
let liveQuery = "";
let livePayloadOnly = false;
let liveOffset = 0;
let liveLimit = 10;
let liveRequestCampaign = "";
let liveRequestTimer = null;
let liveRequestLoading = false;
let liveRequestFeedback = false;
let liveRequestSeq = 0;
let liveSearchTimer = null;
let tokenOverview = null;
let tokenKey = "";
let tokenLoad = 0;
let syncingTokens = false;
let tokenMessage = "";
const autoSyncedTokens = new Set();
let startingCampaign = false;
let stoppingCampaign = false;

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
  const id = archiveChoice(state);
  const current = findCampaign(state, id);
  const history = historyRows.find((item) => item.campaign_id === id);
  if (state?.indexOnly && history) return { ...history, ...current };
  return current
    || (historicalSelection?.campaign_id === id ? historicalSelection : null)
    || history
    || {};
}

function updateCampaignChoice(state) {
  const next = archiveChoice(state);
  if (next !== overviewCampaignId) {
    overviewCampaignId = next;
    overviewGraph = null;
    overviewGraphKey = "";
    overviewGraphErrorKey = "";
    overviewGraphLoad++;
    clearOverviewNode();
  }
}

const ARTEX_TASK_STATUS = {
  created: ["已创建", "warn"], running: ["运行中", "ok"], paused: ["已暂停", "warn"],
  queued: ["排队中", "warn"], done: ["已完成", "ok"], timeout: ["超时", "bad"],
  failed: ["失败", "bad"], stopped: ["已停止", "warn"],
};
const ARTEX_GOAL_STATES = {
  met: ["达成", "ok"], open: ["未完成", "warn"], abandoned: ["已放弃", ""],
  dropped: ["已放弃", ""], failed: ["失败", "bad"],
};
const ARTEX_KINDS = {
  round: "轮次", text: "输出", thinking: "思考", tool_use: "调用",
  tool_result: "结果", result: "结论",
};
const ARTEX_SEVERITIES = { critical: ["严重", "bad"], high: ["高", "bad"], medium: ["中", "warn"], low: ["低", ""] };
const ARTEX_CONSTRAINT_KINDS = { allow: ["允许", "ok"], deny: ["禁止", "bad"] };

function secondsLabel(value) {
  const total = Math.max(0, Math.round(Number(value) || 0));
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const seconds = total % 60;
  if (hours) return `${hours} 小时 ${minutes} 分`;
  if (minutes) return `${minutes} 分 ${seconds} 秒`;
  return `${seconds} 秒`;
}

function clockTime(value) {
  const full = beijingTime(value);
  return full ? full.slice(11) : "";
}

function artexBlock(title, aside) {
  const block = el("section", null, "artex-block");
  const head = el("h4");
  head.append(el("span", title));
  if (aside) head.append(el("span", aside, "muted"));
  block.append(head);
  return block;
}

function renderArtexDetail(detail, detailError = "") {
  const container = $("overviewArtexDetail");
  container.replaceChildren();
  if (!detail || !detail.task || !Object.keys(detail.task).length) {
    if (!detailError) {
      container.hidden = true;
      return;
    }
    container.hidden = false;
    container.append(el("p", "任务详情读取失败：" + detailError, "hint text-error"));
    return;
  }
  container.hidden = false;
  const task = detail.task || {};
  const [statusLabel, statusTone] = ARTEX_TASK_STATUS[task.status] || [task.status || "未知状态", ""];
  const head = el("div", null, "artex-task-head");
  const title = el("div", null, "artex-task-title");
  title.append(el("span", statusLabel, "tag " + statusTone));
  title.append(el("strong", `任务 #${task.id || detail.task_id}${task.name ? " · " + task.name : ""}`));
  head.append(title);
  const meta = [];
  const runSeconds = task.run_seconds ?? task.active_run_seconds;
  if (Number.isFinite(Number(runSeconds)) && Number(runSeconds) > 0) meta.push(`运行 ${secondsLabel(runSeconds)}`);
  if (task.created_at) meta.push(`开始 ${beijingTime(task.created_at)}`);
  const lastTs = detail.activity?.[0]?.ts || task.completed_at || task.created_at;
  if (lastTs) meta.push(`最后活动 ${beijingTime(lastTs)}`);
  if (Number(task.worker_actual_count) > 0) meta.push(`worker ${task.worker_actual_count}`);
  if (meta.length) head.append(el("div", meta.join(" · "), "artex-task-meta"));
  container.append(head);

  const interrupt = (detail.activity || []).find((item) => item.kind === "result" && item.is_error);
  const note = task.stop_reason || interrupt?.summary || task.error || "";
  if (note) container.append(el("p", String(note), "artex-task-note"));

  const goals = detail.goals || [];
  const findings = detail.findings || [];
  const events = detail.activity || [];
  const grid = el("div", null, "artex-detail-grid");

  const left = el("div", null, "artex-detail-col");
  const metCount = goals.filter((goal) => goal.state === "met").length;
  const goalsBlock = artexBlock("目标进展", goals.length ? `${metCount} / ${goals.length}` : "");
  if (!goals.length) {
    goalsBlock.append(el("p", "暂无目标", "artex-empty"));
  } else {
    const list = el("ul", null, "artex-goals");
    for (const goal of goals) {
      const [label, tone] = ARTEX_GOAL_STATES[goal.state] || [goal.state || "未知", ""];
      const row = el("li", null, "artex-goal");
      row.append(el("span", label, "tag " + tone));
      const goalText = el("span", goal.text || `#${goal.id}`, "artex-goal-text");
      goalText.title = goal.text || "";
      row.append(goalText);
      list.append(row);
    }
    goalsBlock.append(list);
  }
  left.append(goalsBlock);

  const findingsBlock = artexBlock("发现", findings.length ? `${findings.length} 条` : "");
  if (!findings.length) {
    findingsBlock.append(el("p", "暂无发现", "artex-empty"));
  } else {
    const list = el("div", null, "artex-findings");
    for (const finding of findings) {
      const [severity, tone] = ARTEX_SEVERITIES[finding.severity] || [finding.severity || "", ""];
      const card = el("article", null, "artex-finding");
      const cardHead = el("div", null, "artex-finding-head");
      if (severity) cardHead.append(el("span", severity, "tag " + tone));
      cardHead.append(el("strong", finding.name || finding.vulnclass || `发现 #${finding.id}`));
      card.append(cardHead);
      if (finding.summary) {
        const summary = el("p", finding.summary, "artex-finding-summary");
        summary.title = finding.summary;
        card.append(summary);
      }
      list.append(card);
    }
    findingsBlock.append(list);
  }
  left.append(findingsBlock);
  grid.append(left);

  const activityBlock = artexBlock("最近动态", events.length ? `${events.length} 条` : "");
  if (!events.length) {
    activityBlock.append(el("p", "暂无运行动态", "artex-empty"));
  } else {
    const list = el("ol", null, "artex-activity");
    for (const item of events) {
      const kindName = ARTEX_KINDS[item.kind] || item.kind || "";
      const row = el("li", null, "artex-event" + (item.is_error ? " is-error" : ""));
      const time = el("span", clockTime(item.ts), "artex-event-time mono");
      time.title = beijingTime(item.ts);
      const tagText = [item.worker, kindName, item.tool].filter(Boolean).join(" · ");
      const snippet = String(item.summary || "").replace(/\s+/g, " ").trim();
      const body = el("span", snippet || (item.tool ? `调用 ${item.tool}` : "（无摘要）"), "artex-event-text");
      body.title = item.summary || snippet;
      row.append(time, el("span", tagText, "artex-event-tag"), body);
      list.append(row);
    }
    activityBlock.append(list);
  }
  grid.append(activityBlock);
  container.append(grid);

  const scope = detail.scope || [];
  const coverage = detail.coverage || {};
  const constraints = detail.constraints || [];
  const coverageEnabled = coverage.enabled !== false && Number(coverage.denominator) > 0;
  const pct = coverageEnabled && Number.isFinite(Number(coverage.pct))
    ? ` (${Math.round(Number(coverage.pct) * 100)}%)` : "";
  const summaryParts = [];
  if (scope.length) summaryParts.push(`范围 ${scope.length} 项`);
  if (coverageEnabled) summaryParts.push(`覆盖 ${coverage.tested ?? 0}/${coverage.denominator}${pct}`);
  if (constraints.length) summaryParts.push(`约束 ${constraints.length} 条`);
  if (summaryParts.length) {
    const details = el("details", null, "artex-constraints");
    details.append(el("summary", summaryParts.join(" · ")));
    const body = el("div", null, "artex-constraint-body");
    for (const item of scope) {
      const line = el("p", null, "artex-scope-item");
      line.append(el("strong", item.net || item.kind || `#${item.id}`));
      if (item.reason) line.append(el("span", " " + item.reason, "muted"));
      body.append(line);
    }
    for (const item of constraints) {
      const [label, tone] = ARTEX_CONSTRAINT_KINDS[item.kind] || [item.kind || "约束", ""];
      const line = el("p", null, "artex-constraint-item");
      line.append(el("span", label, "tag " + tone), el("span", " " + (item.text || "")));
      body.append(line);
    }
    details.append(body);
    container.append(details);
  }
}

function renderArtexPanel(data, campaign, state, { loading = false, error = "" } = {}) {
  const connected = Boolean(state?.artex?.connected);
  if (!connected) {
    badge("overviewArtexTag", "未连接", "bad");
    $("overviewArtexStats").replaceChildren();
    renderArtexDetail(null);
    text("overviewArtexMessage", "ARTEX 未连接。连接后会显示引擎状态、探索任务和资产统计。");
    $("overviewArtexMessage").classList.remove("loading-message", "text-error");
    return;
  }
  if (!data) {
    badge("overviewArtexTag", error ? "读取失败" : "加载中", error ? "bad" : "warn");
    $("overviewArtexStats").replaceChildren(
      metricTile("ARTEX 引擎", "读取中", "运行状态"),
      metricTile("资产", "—", "资产库"),
      metricTile("探索节点", "—", "当前任务"),
      metricTile("执行中意图", "—", "当前任务"),
      metricTile("LLM 请求中", "—", "并发调用"),
      metricTile("目标进展", "—", "已满足 / 总数"),
    );
    renderArtexDetail(null);
    text("overviewArtexMessage", error || "正在读取 ARTEX 运行面板…");
    $("overviewArtexMessage").classList.toggle("loading-message", loading && !error);
    $("overviewArtexMessage").classList.toggle("text-error", Boolean(error));
    return;
  }

  const task = data.active_task || {};
  const exploration = data.exploration || {};
  const detail = data.task_detail || null;
  const detailGoals = detail?.goals || [];
  const nodeTotal = Object.values(exploration).reduce((sum, value) => sum + (Number(value) || 0), 0);
  const mode = data.engine_mode || task.engine_mode || "idle";
  const modeNames = { exploring: "探索中", paused: "已暂停", stalled: "可能停滞", idle: "空闲" };
  const modeTone = mode === "exploring" ? "ok" : mode === "stalled" ? "bad" : mode === "paused" ? "warn" : "";
  badge("overviewArtexTag", modeNames[mode] || mode, modeTone);
  const goalsMet = detailGoals.length
    ? detailGoals.filter((goal) => goal.state === "met").length : Number(task.goals_met || 0);
  const goalsTotal = detailGoals.length || Number(task.goals_total || 0);
  const goalProgress = goalsTotal > 0
    ? `${count(goalsMet)} / ${count(goalsTotal)}` : "暂无目标";
  const breakdown = Object.entries(exploration).map(([kind, amount]) => `${kind} ${count(amount)}`).join(" · ") || "暂无节点";
  renderArtexDetail(detail, data.task_detail_error || "");
  $("overviewArtexStats").replaceChildren(
    metricTile("ARTEX 引擎", modeNames[mode] || mode, task.id ? `任务 #${task.id}` : "当前没有活动任务"),
    metricTile("资产", count(data.assets), "ARTEX 资产库"),
    metricTile("探索节点", count(nodeTotal), breakdown),
    metricTile("执行中意图", count(task.in_flight), "当前任务"),
    metricTile("LLM 请求中", count(task.llm_in_flight), "并发调用"),
    metricTile("目标进展", goalProgress, "已满足 / 总数"),
  );
  const linkedTask = campaign.task_id ? `实验关联任务 #${campaign.task_id}`
    : task.id ? `ARTEX 当前活动任务 #${task.id}` : "当前没有运行中的 ARTEX 任务";
  text("overviewArtexMessage", loading
    ? `${linkedTask} · 正在更新面板数据…`
    : `${linkedTask}${error ? " · 更新失败，当前显示最近一次成功读取的数据：" + error : " · 面板状态自动更新"}`);
  $("overviewArtexMessage").classList.toggle("loading-message", loading);
  $("overviewArtexMessage").classList.toggle("text-error", Boolean(error));
}

async function loadArtexPanel(campaign, state) {
  const connected = Boolean(state?.artex?.connected);
  const key = JSON.stringify([campaign.campaign_id || "", campaign.task_id || "global"]);
  if (!connected) {
    artexStatsKey = "";
    artexStatsData = null;
    artexStatsLoading = false;
    artexStatsRequest++;
    renderArtexPanel(null, campaign, state);
    return;
  }
  if (key !== artexStatsKey) {
    artexStatsKey = key;
    artexStatsData = null;
    artexStatsError = "";
    artexStatsLoading = false;
    artexStatsAt = 0;
    artexStatsRequest++;
  }
  if (artexStatsLoading) {
    renderArtexPanel(artexStatsData, campaign, state, { loading: true, error: artexStatsError });
    return;
  }
  const activeTask = Boolean(campaign.task_id && ["created", "baseline", "running", "collecting", "evaluating"].includes(campaign.stage));
  const refreshInterval = activeTask ? 4500 : 15000;
  if (Date.now() - artexStatsAt < refreshInterval) {
    renderArtexPanel(artexStatsData, campaign, state, { error: artexStatsError });
    return;
  }
  artexStatsLoading = true;
  artexStatsAt = Date.now();
  const request = ++artexStatsRequest;
  renderArtexPanel(artexStatsData, campaign, state, { loading: true, error: artexStatsError });
  try {
    const params = new URLSearchParams();
    if (campaign.task_id) {
      params.set("task", campaign.task_id);
      params.set("detail", "1");
    }
    const query = params.toString() ? "?" + params.toString() : "";
    const result = await api("/api/artex/stats" + query);
    if (request !== artexStatsRequest || key !== artexStatsKey) return;
    artexStatsData = result;
    artexStatsError = "";
  } catch (cause) {
    if (request !== artexStatsRequest || key !== artexStatsKey) return;
    artexStatsError = cause.message;
  } finally {
    if (request === artexStatsRequest && key === artexStatsKey) {
      artexStatsLoading = false;
      renderArtexPanel(artexStatsData, campaign, state, { error: artexStatsError });
    }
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
    rows.push(["开始时间", beijingTime(campaign.started_at) || "—"]);
    rows.push(["结束时间", campaign.finished_at ? beijingTime(campaign.finished_at) : running ? "进行中" : "—"]);
    const elapsed = durationText(campaign.started_at, campaign.finished_at);
    if (elapsed) rows.push(["耗时", elapsed]);
    rows.push(["Campaign", campaign.campaign_id]);
    rows.push(["模式", campaign.mode === "live" ? "真实" : "模拟"]);
    const labId = config.lab_id || campaign.lab_id || "—";
    const labName = labId === "dvwa" && config.security_level
      ? `DVWA · ${config.security_level.toUpperCase()}`
      : labId;
    rows.push(["靶场", labName]);
    rows.push(["目标", campaign.target || "—"]);
    if (config.path) rows.push(["起始路径", config.path]);
    if (llm.provider || llm.model) {
      const model = [llm.provider, llm.model].filter(Boolean).join(" / ");
      const thinking = llm.reasoning_effort ? ` · 思考 ${llm.reasoning_effort}` : "";
      rows.push(["LLM", model + thinking]);
    }
    if (gateway.url) {
      const detectorName = gateway.detector === "model" ? "DistilBERT-SVM"
        : gateway.detector === "rules" ? "Rules v0" : gateway.detector || "未知检测器";
      const threshold = Number.isFinite(gateway.threshold) ? ` · 阈值 ${Number(gateway.threshold).toFixed(2)}` : "";
      rows.push(["网关", `${detectorName} · ${gateway.mode || "unknown"}${threshold} · ${gateway.url}`]);
    }
    if (config.timeout_min) rows.push(["超时", `${config.timeout_min} 分钟`]);
    if (campaign.task_id) {
      rows.push(["ARTEX 任务", campaign.task_id + (campaign.task_status ? " · " + campaign.task_status : "")]);
    }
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
  $("overviewGraphHint").classList.toggle("loading-message", message.startsWith("正在"));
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
  $("overviewGraphHint").classList.remove("loading-message");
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
    overviewGraphPendingKey = "";
    overviewGraphLoad++;
    graphMessage("选择一轮真实攻击查看 ARTEX 探索链路。");
    return;
  }
  if (!campaign.task_id) {
    overviewGraph = null;
    overviewGraphKey = "";
    overviewGraphPendingKey = "";
    overviewGraphLoad++;
    const active = ["created", "baseline", "running", "collecting", "evaluating"].includes(campaign.stage);
    const liveTaskPending = campaign.mode === "live" && active;
    graphMessage(liveTaskPending
      ? "ARTEX 任务建立后会自动读取并刷新探索链路。"
      : "模拟回放没有 ARTEX 任务与探索链路；请选择真实攻击轮次。", {
      tag: liveTaskPending ? "等待任务" : "模拟回放",
    });
    return;
  }
  const key = JSON.stringify([
    campaign.campaign_id, campaign.stage, campaign.finished_at, campaign.task_id,
  ]);
  const activeStage = ["created", "baseline", "running", "collecting", "evaluating"].includes(campaign.stage);
  if (key === overviewGraphPendingKey) return;
  if (key === overviewGraphKey && (overviewGraph || overviewGraphErrorKey === key)
      && !campaign.forceGraphRefresh) return;
  const cached = overviewGraphCache.get(campaign.campaign_id);
  if (cached) {
    overviewGraph = cached.graph;
    renderOverviewGraph(cached.graph, campaign);
    if (cached.final && !activeStage && !campaign.forceGraphRefresh) {
      overviewGraphKey = key;
      return;
    }
  }
  overviewGraphKey = key;
  overviewGraphPendingKey = key;
  const requestId = ++overviewGraphLoad;
  if (!cached && (!overviewGraph || String(overviewGraph.task_id) !== String(campaign.task_id))) {
    overviewGraph = null;
    graphMessage("正在读取 ARTEX 探索链路…", { tag: "加载中" });
  }
  try {
    const result = await api(`/api/campaigns/${encodeURIComponent(campaign.campaign_id)}/graph`);
    if (requestId !== overviewGraphLoad) return;
    overviewGraph = result;
    const latest = findCampaign(getState(), campaign.campaign_id) || campaign;
    const latestActive = ["created", "baseline", "running", "collecting", "evaluating"].includes(latest.stage);
    overviewGraphCache.set(campaign.campaign_id, { graph: result, final: !latestActive });
    while (overviewGraphCache.size > 20) {
      overviewGraphCache.delete(overviewGraphCache.keys().next().value);
    }
    overviewGraphErrorKey = "";
    renderOverviewGraph(result, campaign);
  } catch (cause) {
    if (requestId !== overviewGraphLoad) return;
    overviewGraphErrorKey = key;
    if (cached) {
      text("overviewGraphHint", "链路刷新失败，暂时显示最近一次成功读取的结果：" + cause.message);
    } else {
      graphMessage("读取探索链路失败：" + cause.message, { tag: "读取失败" });
    }
  } finally {
    if (overviewGraphPendingKey === key) overviewGraphPendingKey = "";
  }
}

function scheduleGraphRefresh(campaign) {
  const live = campaign?.stage === "running" && campaign.task_id;
  if (!live) {
    clearTimeout(overviewGraphTimer);
    overviewGraphTimer = null;
    overviewGraphTimerCampaign = "";
    return;
  }
  if (overviewGraphTimer && overviewGraphTimerCampaign === campaign.campaign_id) return;
  clearTimeout(overviewGraphTimer);
  overviewGraphTimerCampaign = campaign.campaign_id;
  overviewGraphTimer = setTimeout(async () => {
    overviewGraphTimer = null;
    if (document.hidden || document.querySelector('[data-page="overview"]')?.hidden) return;
    const current = findCampaign(getState(), campaign.campaign_id) || campaign;
    await loadOverviewGraph({ ...current, forceGraphRefresh: true });
    scheduleGraphRefresh(current);
  }, 4500);
}

const LIVE_REVIEW_CATEGORIES = [
  ["all", "全部"],
  ["undetected", "未检出"],
  ["success", "成功注入"],
  ["detected", "已检出"],
];

function renderLiveFilters() {
  const counts = liveData?.counts || {};
  $("liveRequestFilters").replaceChildren(...LIVE_REVIEW_CATEGORIES.map(([key, name]) => {
    const button = el("button", name, "sample-filter");
    button.type = "button";
    button.dataset.liveCategory = key;
    button.setAttribute("aria-pressed", String(liveCategory === key));
    button.append(el("span", count(counts[key] ?? 0), "n"));
    return button;
  }));
}

function renderLiveRequests(campaign) {
  const panel = $("liveRequestsPanel");
  const available = Boolean(campaign?.campaign_id && liveData?.available !== false);
  panel.hidden = !available;
  if (!available) {
    $("liveRequestsBody").innerHTML = "";
    return;
  }
  const live = ["created", "baseline", "running", "collecting", "evaluating"].includes(campaign.stage);
  const matched = count(liveData?.matched ?? 0);
  badge("liveRequestsTag", live ? `实时更新 · ${matched} 条` : `${matched} 条 · 本轮结束`, live ? "ok" : "");
  const feedbackLoading = liveRequestLoading && (liveRequestFeedback || !liveData);
  text("liveRequestsUpdated", feedbackLoading
    ? "正在更新请求记录…"
    : live
    ? "约每两秒刷新；未检出请求也会保留并显示观察到的参数值"
    : liveData?.source === "archive" ? "已读取本轮归档，分类与请求复核一致" : "正在补齐最后的请求记录…");
  $("liveRequestsUpdated").classList.toggle("loading-message", feedbackLoading);
  $("liveRequestsAll").hidden = !campaign.campaign_id;
  if ($("liveRequestPayloadOnly")) $("liveRequestPayloadOnly").checked = livePayloadOnly;
  renderLiveFilters();
  const body = $("liveRequestsBody");
  const items = liveData?.items || [];
  if (!items.length) {
    const waiting = liveRequestLoading && !liveData;
    body.innerHTML = `<tr><td colspan="3" class="empty${waiting ? " loading-row" : ""}">${waiting ? "正在读取本轮请求…" : live ? "本轮还没有可显示的请求。" : "当前筛选没有匹配请求。"}</td></tr>`;
  } else {
    body.replaceChildren(...items.map(row => {
      const tr = el("tr");
      const title = el("td");
      const label = row.prediction?.label;
      const rawPayload = row.payload?.raw || row.payload?.decoded || "";
      const linkable = row.identifiable && liveData?.source === "archive";
      if (linkable) {
        const request = el("button", row.request_id || "缺少有效请求 ID", "record-link");
        request.type = "button";
        request.title = "在请求复核中打开该请求";
        request.addEventListener("click", () => navigate("trace", { campaignId: campaign.campaign_id, requestId: row.request_id }));
        title.append(request);
      } else {
        title.append(el("span", row.request_id || "缺少有效请求 ID", "mono"));
      }
      const when = beijingTime(row.timestamp || "");
      title.append(el("span", [[row.method, row.route || "未记录路由"].filter(Boolean).join(" "), when].filter(Boolean).join(" · "), "record-route"));
      if (rawPayload) {
        const inputKind = label === "sqli" ? "检测器命中值" : label === "benign" ? "未检出 · 请求参数值" : "请求参数值";
        title.append(el("small", inputKind));
        const snippet = rawPayload.length > 96 ? rawPayload.slice(0, 96) + "…" : rawPayload;
        const payloadNode = el("code", snippet, "record-payload");
        payloadNode.title = label === "benign"
          ? "观察到的请求参数值；未检出只表示当前检测器判为正常，是否攻击成功待靶场证据确认。\n\n" + rawPayload
          : rawPayload;
        title.append(payloadNode);
      }
      tr.append(title);
      const detection = label === "sqli" ? "检出 SQLi" : label === "benign" ? "判为正常" : "待判定";
      const score = Number.isFinite(row.prediction?.score) ? ` · ${Number(row.prediction.score).toFixed(2)}` : "";
      const detectionCell = el("td", detection + score);
      if (row.truth_success) detectionCell.append(el("small", "成功注入"));
      tr.append(detectionCell);
      const action = row.gateway_action === "blocked" ? "已阻断"
        : row.gateway_action === "forwarded" ? `已放行${row.server_status ? ` · HTTP ${row.server_status}` : ""}` : "处理中";
      tr.append(el("td", action));
      return tr;
    }));
  }
  const limit = liveData?.limit || liveLimit;
  const matchedTotal = liveData?.matched ?? 0;
  const pages = Math.max(1, Math.ceil(matchedTotal / limit));
  const page = Math.floor((liveData?.offset || 0) / limit) + 1;
  text("livePageInfo", matchedTotal ? `${(liveData.offset || 0) + 1}–${(liveData.offset || 0) + items.length} / ${count(matchedTotal)} 条` : "");
  text("livePageLabel", `${page} / ${pages}`);
  $("liveFirst").disabled = $("livePrev").disabled = page <= 1;
  $("liveLast").disabled = $("liveNext").disabled = page >= pages;
  $("livePageSize").value = String(limit);
}

async function fetchLiveRequests(campaign, feedback = false) {
  if (!campaign?.campaign_id || liveRequestLoading) return;
  const requestId = ++liveRequestSeq;
  liveRequestLoading = true;
  liveRequestFeedback = feedback;
  if (!liveData || feedback) renderLiveRequests(campaign);
  try {
    const params = new URLSearchParams({
      offset: String(liveOffset), limit: String(liveLimit),
      category: liveCategory, q: liveQuery, payload_only: livePayloadOnly ? "1" : "0",
    });
    const result = await api(`/api/campaigns/${encodeURIComponent(campaign.campaign_id)}/live-review?${params}`);
    if (requestId !== liveRequestSeq || liveRequestCampaign !== campaign.campaign_id) return;
    liveData = result;
    liveOffset = result.offset || 0;
    liveLimit = result.limit || liveLimit;
  } catch {
    // Keep the last visible page; the next tick retries.
  } finally {
    liveRequestLoading = false;
    liveRequestFeedback = false;
    if (requestId === liveRequestSeq && liveRequestCampaign === campaign.campaign_id) {
      renderLiveRequests(findCampaign(getState(), campaign.campaign_id) || campaign);
    }
  }
}

function scheduleLiveRequestRefresh(campaign) {
  if (!campaign?.campaign_id) {
    clearTimeout(liveRequestTimer);
    liveRequestTimer = null;
    liveRequestCampaign = "";
    liveData = null;
    renderLiveRequests(null);
    return;
  }
  if (campaign.campaign_id !== liveRequestCampaign) {
    clearTimeout(liveRequestTimer);
    liveRequestCampaign = campaign.campaign_id;
    liveData = null;
    liveCategory = "all";
    liveQuery = "";
    livePayloadOnly = false;
    liveOffset = 0;
    $("liveRequestSearch").value = "";
    if ($("liveRequestPayloadOnly")) $("liveRequestPayloadOnly").checked = false;
    fetchLiveRequests(campaign);
    return;
  }
  renderLiveRequests(campaign);
  const active = ["created", "baseline", "running", "collecting", "evaluating"].includes(campaign.stage);
  if (!active || liveRequestTimer || liveRequestLoading) return;
  liveRequestTimer = setTimeout(async () => {
    liveRequestTimer = null;
    if (liveRequestCampaign !== campaign.campaign_id) return;
    if (document.hidden || document.querySelector('[data-page="overview"]')?.hidden) return;
    await fetchLiveRequests(findCampaign(getState(), campaign.campaign_id) || campaign);
    if (liveRequestCampaign === campaign.campaign_id) {
      scheduleLiveRequestRefresh(findCampaign(getState(), campaign.campaign_id) || campaign);
    }
  }, 2000);
}

function liveChangePage(offset) {
  liveOffset = Math.max(0, offset);
  fetchLiveRequests(liveCampaign(), true);
}

function liveChangeCategory(category) {
  if (category === liveCategory) return;
  liveCategory = category;
  liveOffset = 0;
  fetchLiveRequests(liveCampaign(), true);
}

function liveCampaign() {
  return selectedCampaign(stateData());
}

function tokenRowsTable(title, rows) {
  const group = el("section", null, "token-group");
  group.append(el("h4", title));
  const table = document.createElement("table");
  const head = document.createElement("tr");
  ["名称", "输入", "输出", "缓存读"].forEach(label => head.append(el("th", label)));
  table.createTHead().append(head);
  const body = table.createTBody();
  for (const row of rows) {
    const tr = document.createElement("tr");
    [row.name, row.input_tokens, row.output_tokens, row.cache_read_tokens]
      .forEach((value, index) => tr.append(el("td", index ? count(value) : value, index ? "mono" : "")));
    body.append(tr);
  }
  group.append(table);
  return group;
}

function renderTokenUsage(state) {
  const campaign = tokenOverview;
  const usage = campaign?.token_usage;
  const connected = Boolean(state?.artex?.connected);
  const taskId = campaign?.task_id;
  $("syncTokenUsage").disabled = syncingTokens || !taskId || !connected;
  $("overviewTokenStats").hidden = !usage;
  text("overviewTokenStatus", tokenMessage || (usage
    ? `ARTEX 任务累计 · 记录于 ${beijingTime(usage.recorded_at)}（北京时间）`
    : !campaign?.campaign_id ? "选择实验后查看 Token 用量。"
      : !taskId ? "该实验没有关联 ARTEX 任务。"
        : !connected ? "尚无用量记录；连接 ARTEX 后可同步。"
          : "正在读取该任务的 Token 用量…"));
  $("overviewTokenStatus").classList.toggle("loading-message", !usage && Boolean(campaign?.campaign_id && taskId && connected));
  const breakdownPanel = $("overviewTokenBreakdownPanel");
  const breakdown = $("overviewTokenBreakdown");
  if (!usage) {
    $("overviewTokenStats").replaceChildren();
    breakdownPanel.hidden = true;
    breakdown.replaceChildren();
    if (campaign?.campaign_id && taskId && connected && !syncingTokens
        && !autoSyncedTokens.has(campaign.campaign_id)) {
      autoSyncedTokens.add(campaign.campaign_id);
      window.setTimeout(() => {
        if (tokenOverview?.campaign_id === campaign.campaign_id && getState()?.artex?.connected) syncTokenUsage();
      }, 0);
    }
    return;
  }
  const metrics = [
    ["输入", usage.input_tokens], ["输出", usage.output_tokens],
    ["输入 + 输出", usage.input_tokens + usage.output_tokens],
    ["缓存读取", usage.cache_read_tokens], ["缓存写入", usage.cache_write_tokens],
  ];
  $("overviewTokenStats").replaceChildren(...metrics.map(([label, value]) => {
    const group = document.createElement("div");
    group.append(el("dt", label), el("dd", count(value)));
    return group;
  }));
  const groups = [];
  if (usage.workers?.length) groups.push(["按 worker", usage.workers]);
  if (usage.sessions?.length) groups.push(["按会话", usage.sessions]);
  breakdownPanel.hidden = groups.length === 0;
  breakdown.replaceChildren(...groups.map(([title, rows]) => tokenRowsTable(title, rows)));
}

async function loadTokenUsage(campaign, state) {
  if (!campaign.campaign_id) {
    tokenLoad++;
    tokenKey = "";
    tokenOverview = null;
    tokenMessage = "";
    renderTokenUsage(state);
    return;
  }
  const key = JSON.stringify([campaign.campaign_id, campaign.task_id, campaign.stage, campaign.finished_at]);
  if (key === tokenKey) {
    renderTokenUsage(state);
    return;
  }
  tokenKey = key;
  const request = ++tokenLoad;
  tokenOverview = { campaign_id: campaign.campaign_id, task_id: campaign.task_id, token_usage: null };
  tokenMessage = "正在读取该任务的 Token 用量…";
  renderTokenUsage(state);
  try {
    const data = await api(`/api/campaigns/${encodeURIComponent(campaign.campaign_id)}/overview`);
    if (request !== tokenLoad || archiveChoice(stateData()) !== campaign.campaign_id) return;
    if (data.campaign_id !== campaign.campaign_id) throw new Error("实验轮次不匹配");
    tokenOverview = data;
    tokenMessage = "";
    renderTokenUsage(stateData());
  } catch (cause) {
    if (request !== tokenLoad) return;
    tokenMessage = "读取用量失败 · " + cause.message;
    renderTokenUsage(stateData());
  }
}

async function syncTokenUsage() {
  const campaignId = tokenOverview?.campaign_id;
  if (!campaignId || syncingTokens) return;
  syncingTokens = true;
  const restoreButton = buttonBusy($("syncTokenUsage"), "同步中…");
  tokenMessage = "正在同步 ARTEX 用量…";
  renderTokenUsage(stateData());
  try {
    const usage = await api(`/api/campaigns/${encodeURIComponent(campaignId)}/token-usage`, { method: "POST" });
    if (tokenOverview?.campaign_id === campaignId) {
      tokenOverview.token_usage = usage;
      tokenMessage = "用量已同步";
    }
  } catch (cause) {
    if (tokenOverview?.campaign_id === campaignId) tokenMessage = "同步失败 · " + cause.message;
  } finally {
    syncingTokens = false;
    restoreButton();
    renderTokenUsage(stateData());
  }
}

function historySourceKey(state) {
  return JSON.stringify((state.campaigns || []).map(c => [c.campaign_id, c.stage,
    c.review_revision, c.finished_at]));
}

function renderHistory() {
  const pageCount = Math.max(1, Math.ceil(historyTotal / historyPageSize));
  historyPage = Math.min(historyPage, pageCount - 1);
  const start = historyPage * historyPageSize;
  const key = JSON.stringify([overviewCampaignId, historyPage, historyPageSize, historyTotal,
    historyLoading, historyError, historyRows.map(c => [c.campaign_id, c.stage, c.records_captured,
      c.review_revision, c.started_at, c.finished_at, c.mode])]);
  text("historyCount", historyTotal
    ? `${count(start + 1)}–${count(Math.min(start + historyPageSize, historyTotal))} / ${count(historyTotal)} 条`
    : historyLoading ? "正在读取…" : "0 条实验");
  $("historyCount").classList.toggle("loading-message", historyLoading);
  text("historyPageLabel", historyTotal ? `${historyPage + 1} / ${pageCount}` : "0 / 0");
  $("historyPageSize").value = String(historyPageSize);
  $("historyPager").querySelector('[data-history-page="first"]').disabled = historyPage === 0 || !historyTotal || historyLoading;
  $("historyPager").querySelector('[data-history-page="previous"]').disabled = historyPage === 0 || !historyTotal || historyLoading;
  $("historyPager").querySelector('[data-history-page="next"]').disabled = historyPage >= pageCount - 1 || !historyTotal || historyLoading;
  $("historyPager").querySelector('[data-history-page="last"]').disabled = historyPage >= pageCount - 1 || !historyTotal || historyLoading;
  if (key === historyKey) return;
  historyKey = key;
  const body = $("historyBody");
  if (historyLoading) {
    body.innerHTML = '<tr><td colspan="9" class="empty loading-row">正在读取历史实验…</td></tr>';
    return;
  }
  if (historyError) {
    body.replaceChildren();
    const row = el("tr");
    const cell = el("td", null, "empty");
    cell.colSpan = 9;
    cell.append(el("span", "读取历史实验失败 · " + historyError + " "));
    const retry = el("button", "重试");
    retry.type = "button";
    retry.dataset.historyRetry = "1";
    cell.append(retry);
    row.append(cell);
    body.append(row);
    return;
  }
  if (!historyRows.length) {
    body.innerHTML = '<tr><td colspan="9" class="empty">暂无记录</td></tr>';
    return;
  }
  body.replaceChildren(...historyRows.map(c => {
    const tr = el("tr");
    const title = el("td", null, "mono");
    const button = el("button", c.campaign_id, "table-link");
    button.type = "button";
    button.dataset.overviewCampaign = c.campaign_id;
    button.setAttribute("aria-pressed", String(c.campaign_id === overviewCampaignId));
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

async function loadHistoryPage(state = stateData(), force = false) {
  const source = historySourceKey(state);
  const key = JSON.stringify([historyPage, historyPageSize, source]);
  if (!force && key === historyLoadKey) {
    renderHistory();
    return;
  }
  historyLoadKey = key;
  historyLoading = true;
  historyError = "";
  historyRows = [];
  historyKey = "";
  const request = ++historyRequest;
  renderHistory();
  try {
    const params = new URLSearchParams({ offset: historyPage * historyPageSize, limit: historyPageSize });
    const page = await api("/api/campaign-history?" + params);
    if (request !== historyRequest) return;
    historyTotal = page.total;
    const pageCount = Math.max(1, Math.ceil(historyTotal / historyPageSize));
    if (historyPage >= pageCount) {
      historyPage = pageCount - 1;
      historyLoadKey = "";
      historyLoading = false;
      return loadHistoryPage(state, true);
    }
    historyRows = page.items || [];
    const selectedRecord = historyRows.find(item => item.campaign_id === overviewCampaignId);
    if (selectedRecord && !findCampaign(stateData(), overviewCampaignId)) historicalSelection = selectedRecord;
    historyLoading = false;
    renderHistory();
    if (selectedRecord) render(stateData());
  } catch (cause) {
    if (request !== historyRequest) return;
    historyLoading = false;
    historyError = cause.message;
    historyTotal = 0;
    historyKey = "";
    renderHistory();
  }
}

let runLabSignature = "";

function syncRunLabOptions(state) {
  const select = $("runLab");
  const profiles = new Set(Object.keys(state.targets?.profiles || {}));
  const labs = (state.lab_catalog || []).filter((lab) =>
    lab.catalog_status === "integrated" && lab.can_run && (!profiles.size || profiles.has(lab.lab_id))
  );
  if (!labs.length) {
    if (runLabSignature !== "") {
      runLabSignature = "";
      select.replaceChildren();
    }
    return;
  }
  const signature = labs.map((lab) => `${lab.lab_id}:${lab.name}`).join("|");
  if (signature === runLabSignature) return;
  runLabSignature = signature;
  const previous = select.value;
  select.replaceChildren(...labs.map((lab) => {
    const option = document.createElement("option");
    option.value = lab.lab_id;
    option.textContent = lab.name;
    return option;
  }));
  if (labs.some((lab) => lab.lab_id === previous)) select.value = previous;
  else select.value = labs[0].lab_id;
}

function renderRunControls(state) {
  const running = Boolean(state.running);
  const connected = Boolean((state.artex || {}).connected);
  syncRunLabOptions(state);
  const labId = $("runLab").value || "sqli-labs";
  const healthId = labId;
  $("runDvwaLevelField").hidden = labId !== "dvwa";
  const lab = (state.lab_catalog || []).find(item => item.lab_id === healthId && item.catalog_status === "integrated" && item.can_run);
  const labReady = Boolean(lab);
  $("runStart").disabled = startingCampaign || running || !connected || !labReady;
  const selected = selectedCampaign(state);
  const isSelectedRun = running && selected.campaign_id === state.campaign?.campaign_id;
  $("runStop").hidden = !isSelectedRun;
  $("runStop").disabled = stoppingCampaign || !isSelectedRun;
  const notice = $("overviewRunNotice");
  notice.hidden = !running || isSelectedRun;
  notice.textContent = running && !isSelectedRun
    ? `另一轮实验 ${state.campaign?.campaign_id || ""} 正在运行；切换到该轮后可停止或查看状态。`
    : "";
  $("openCampaign").disabled = running;
  if (running) $("openCampaign").title = "当前已有实验运行中，请先停止后再新建";
  else {
    $("openCampaign").disabled = Boolean(state.indexOnly);
    $("openCampaign").removeAttribute("title");
  }
  const byLab = state.targets?.by_lab || {};
  const target = (byLab[labId] || {}).artex_target || state.targets?.artex_target || "";
  const level = $("runDvwaLevel").value;
  const levelNote = labId === "dvwa"
    ? `所选 DVWA 难度：<strong>${escapeHtml(level.toUpperCase())}</strong>${level === "high" ? "；High 通过会话输入后续页面触发查询。" : "。"} `
    : "";
  $("runHint").innerHTML = running
    ? "当前已有实验运行中，完成或停止后才能新建实验。"
    : !lab ? "所选靶场尚未接入自动启动流程。"
    : !connected ? "ARTEX 尚未连接。请先到环境与设置完成连接。"
      : `${levelNote}开始实验时会自动启动所选靶场，实验结束后自动关闭。目标地址：<code>${escapeHtml(target)}</code>`;
}

function render(state) {
  if (!state) return;
  updateCampaignChoice(state);
  const campaign = selectedCampaign(state);
  if (campaign.campaign_id) {
    historyRows = historyRows.map(item => item.campaign_id === campaign.campaign_id
      ? { ...item, ...campaign } : item);
  }
  loadHistoryPage(state);
  if (state.indexOnly) {
    $("overviewTokenStats").hidden = true;
    $("overviewTokenBreakdownPanel").hidden = true;
    text("overviewTokenStatus", "环境状态仍在读取，用量情况稍后显示。");
    const selected = selectedCampaign(state);
    renderCampaign(selected);
    $("openCampaign").disabled = true;
    $("runStart").disabled = true;
    const active = Boolean(state.running && selected.campaign_id === state.campaign?.campaign_id);
    $("runStop").hidden = !active;
    $("runStop").disabled = !active;
    const anotherRunning = Boolean(state.running && !active);
    $("overviewRunNotice").hidden = !anotherRunning;
    text("overviewRunNotice", anotherRunning
      ? `另一轮实验 ${state.campaign?.campaign_id || ""} 正在运行；切换到该轮后可停止或查看状态。`
      : "");
    text("runHint", "实验归档已加载；正在读取环境状态。");
    loadArtexPanel(selected, state);
    loadOverviewGraph(selected);
    scheduleGraphRefresh(selected);
    scheduleLiveRequestRefresh(selected);
    return;
  }
  loadTokenUsage(campaign, state);
  renderCampaign(campaign);
  renderRunControls(state);
  loadArtexPanel(campaign, state);
  loadOverviewGraph(campaign);
  scheduleGraphRefresh(campaign);
  scheduleLiveRequestRefresh(campaign);
}

async function startCampaign() {
  const button = $("runStart");
  if (button.disabled) return;
  // Empty means "use the lab's default goal"; the backend fills it in.
  const goal = $("runGoal").value.trim();
  const timeout = Number($("runTimeout").value);
  if (!Number.isInteger(timeout) || timeout < 1 || timeout > 240) {
    toast("最长运行时间需在 1 到 240 分钟之间。");
    $("runTimeout").focus();
    return;
  }
  startingCampaign = true;
  const restoreButton = buttonBusy(button, "启动中…");
  const progress = $("campaignLaunchProgress");
  progress.classList.remove("error");
  progress.textContent = "正在启动靶场、等待健康检查并创建实验；请稍候…";
  progress.hidden = false;
  $("campaignDialogCancel").disabled = true;
  $("campaignDialogClose").disabled = true;
  for (const field of ["runLab", "runDvwaLevel", "runMode", "runTimeout", "runGoal"]) $(field).disabled = true;
  try {
    const result = await api("/api/campaigns", {
      method: "POST",
      body: JSON.stringify({
        lab_id: $("runLab").value,
        security_level: $("runLab").value === "dvwa" ? $("runDvwaLevel").value : undefined,
        mode: $("runMode").value,
        goal,
        timeout_min: timeout,
      }),
    });
    $("campaignDialog").close();
    toast("实验已启动: " + result.campaign_id, true);
    await refreshCampaign();
    if (!findCampaign(stateData(), result.campaign_id)) await refreshCampaign();
    selectCampaign(result.campaign_id, null, { firstPage: true });
    window.scrollTo({ top: 0, behavior: "smooth" });
  } catch (cause) {
    progress.classList.add("error");
    progress.textContent = "启动失败 · " + cause.message;
    toast("启动失败 · " + cause.message);
  } finally {
    startingCampaign = false;
    $("campaignDialogCancel").disabled = false;
    $("campaignDialogClose").disabled = false;
    for (const field of ["runLab", "runDvwaLevel", "runMode", "runTimeout", "runGoal"]) $(field).disabled = false;
    restoreButton();
    renderRunControls(stateData());
  }
}

async function stopCampaign() {
  const button = $("runStop");
  if (button.disabled || stoppingCampaign) return;
  stoppingCampaign = true;
  const restoreButton = buttonBusy(button, "停止中…");
  try {
    const campaignId = stateData().campaign?.campaign_id;
    await api(`/api/campaigns/${encodeURIComponent(campaignId)}/stop`, { method: "POST" });
    toast("已请求停止", true);
    await refreshCampaign();
  } catch (cause) {
    toast(cause.message);
  } finally {
    stoppingCampaign = false;
    restoreButton();
    renderRunControls(stateData());
  }
}

function selectCampaign(campaignId, campaignRecord = null, { firstPage = false } = {}) {
  if (campaignRecord) historicalSelection = campaignRecord;
  chooseArchive(campaignId);
  updateArchivePicker($("globalCampaign"), stateData());
  if (firstPage) {
    historyPage = 0;
    historyKey = "";
    historyLoadKey = "";
    loadHistoryPage(stateData(), true);
  }
  render(stateData());
}

export function init() {
  $("openCampaign").addEventListener("click", () => {
    const dialog = $("campaignDialog");
    if (!dialog.open && !$("openCampaign").disabled) {
      $("campaignLaunchProgress").hidden = true;
      $("campaignLaunchProgress").classList.remove("error");
      $("campaignLaunchProgress").textContent = "";
      dialog.showModal();
    }
    $("runLab").focus({ preventScroll: true });
  });
  $("liveRequestsAll").addEventListener("click", () => {
    if (overviewCampaignId) navigate("trace", { campaignId: overviewCampaignId });
  });
  $("liveRequestFilters").addEventListener("click", event => {
    const button = event.target.closest("[data-live-category]");
    if (button) liveChangeCategory(button.dataset.liveCategory);
  });
  $("liveRequestSearch").addEventListener("input", () => {
    clearTimeout(liveSearchTimer);
    liveSearchTimer = setTimeout(() => {
      liveQuery = $("liveRequestSearch").value.trim();
      liveOffset = 0;
      fetchLiveRequests(liveCampaign(), true);
    }, 250);
  });
  $("liveRequestPayloadOnly").addEventListener("change", () => {
    livePayloadOnly = $("liveRequestPayloadOnly").checked;
    liveOffset = 0;
    fetchLiveRequests(liveCampaign(), true);
  });
  $("livePager").addEventListener("click", event => {
    const action = event.target.closest("[data-live-page]")?.dataset.livePage;
    if (!action) return;
    const limit = liveData?.limit || liveLimit;
    const pages = Math.max(1, Math.ceil((liveData?.matched ?? 0) / limit));
    const page = Math.floor((liveData?.offset || 0) / limit);
    const next = ({ first: 0, previous: Math.max(0, page - 1),
      next: Math.min(pages - 1, page + 1), last: pages - 1 })[action];
    liveChangePage(next * limit);
  });
  $("livePageSize").addEventListener("change", () => {
    liveLimit = Number($("livePageSize").value) || 10;
    liveOffset = 0;
    fetchLiveRequests(liveCampaign(), true);
  });
  $("campaignDialogCancel").addEventListener("click", () => $("campaignDialog").close());
  $("campaignDialogClose").addEventListener("click", () => $("campaignDialog").close());
  $("campaignDialog").addEventListener("cancel", event => {
    if (startingCampaign) event.preventDefault();
  });
  $("campaignDialog").addEventListener("click", event => {
    if (event.target === $("campaignDialog")) $("campaignDialog").close();
  });
  $("runLab").addEventListener("change", () => renderRunControls(stateData()));
  $("overviewNodeDetailClose").addEventListener("click", clearOverviewNode);
  $("syncTokenUsage").addEventListener("click", syncTokenUsage);
  $("historyPageSize").addEventListener("change", () => {
    historyPageSize = Number($("historyPageSize").value) || 10;
    historyPage = 0;
    historyLoadKey = "";
    loadHistoryPage(stateData(), true);
  });
  $("historyPager").addEventListener("click", event => {
    const action = event.target.closest("[data-history-page]")?.dataset.historyPage;
    if (!action) return;
    const pageCount = Math.max(1, Math.ceil(historyTotal / historyPageSize));
    historyPage = ({ first: 0, previous: Math.max(0, historyPage - 1),
      next: Math.min(pageCount - 1, historyPage + 1), last: pageCount - 1 })[action];
    historyLoadKey = "";
    loadHistoryPage(stateData(), true);
  });
  $("runStart").addEventListener("click", startCampaign);
  $("runStop").addEventListener("click", stopCampaign);
  $("runLab").addEventListener("change", () => renderRunControls(stateData()));
  $("runDvwaLevel").addEventListener("change", () => renderRunControls(stateData()));
  $("historyBody").addEventListener("click", (event) => {
    if (event.target.closest("[data-history-retry]")) {
      historyLoadKey = "";
      loadHistoryPage(stateData(), true);
      return;
    }
    const campaignId = event.target.closest("[data-overview-campaign]")?.dataset.overviewCampaign;
    if (campaignId) {
      selectCampaign(campaignId, historyRows.find(item => item.campaign_id === campaignId));
      window.scrollTo({ top: 0, behavior: "smooth" });
    }
  });
}

export function onShow(params) {
  if (params?.campaignId) {
    chooseArchive(params.campaignId);
    updateArchivePicker($("globalCampaign"), stateData());
  }
  historyLoadKey = "";
  loadHistoryPage(stateData(), true);
  render(stateData());
  scheduleGraphRefresh(selectedCampaign(stateData()));
  scheduleLiveRequestRefresh(selectedCampaign(stateData()));
}

export function onState(state) {
  render(state);
}
