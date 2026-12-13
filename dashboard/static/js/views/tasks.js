import { api } from "../core/api.js";
import { bindArchivePicker, chooseArchive, findCampaign, updateArchivePicker } from "../core/campaigns.js";
import { $, beijingTime, count, el, text } from "../core/dom.js";
import { navigate } from "../core/router.js";
import { getState } from "../core/store.js";

export const id = "tasks";

let taskOverview = null;
let taskKey = "";
let taskLoad = 0;
let syncingTokens = false;
let tokenMessage = "";
const autoSynced = new Set();

function stateData() {
  return getState() || {};
}

function taskStatus(message) {
  text("taskOverviewStatus", message);
  $("taskOverviewStatus").hidden = false;
  $("taskOverview").hidden = true;
}

async function loadTaskOverview() {
  const state = stateData();
  const campaignId = updateArchivePicker($("taskCampaign"), state);
  if (!campaignId) {
    taskLoad++;
    taskKey = "";
    taskOverview = null;
    taskStatus("暂无可查看的实验。");
    return;
  }
  const entry = findCampaign(state, campaignId) || {};
  const key = JSON.stringify([campaignId, entry.stage, entry.task_id, entry.records_captured, entry.review_revision, entry.finished_at]);
  if (key === taskKey) {
    if (taskOverview) renderTokenUsage();
    return;
  }
  taskKey = key;
  const requestId = ++taskLoad;
  taskOverview = null;
  tokenMessage = "";
  taskStatus("正在读取实验过程…");
  try {
    const overview = await api(`/api/campaigns/${encodeURIComponent(campaignId)}/overview`);
    if (requestId !== taskLoad) return;
    if (overview.campaign_id !== campaignId) throw new Error("实验轮次不匹配");
    taskOverview = overview;
    renderTaskOverview();
  } catch (cause) {
    if (requestId !== taskLoad) return;
    taskKey = "";
    taskStatus("读取实验过程失败：" + cause.message);
  }
}

function renderTaskOverview() {
  $("taskOverviewStatus").hidden = true;
  $("taskOverview").hidden = false;
  const fields = [
    ["靶场", taskOverview.lab || "档案未记录"],
    ["目标入口", taskOverview.target_origin || "档案未记录"],
    ["ARTEX 任务", taskOverview.task_id || "无关联任务"],
    ["网关请求", count(taskOverview.requests)],
    ["已归档请求", count(taskOverview.archived)],
  ];
  $("taskScope").replaceChildren(...fields.flatMap(([key, value]) => [el("dt", key), el("dd", value)]));
  const phaseStates = { current: ["当前阶段", "warn"], observed: ["有记录", "ok"], unknown: ["暂无记录", ""] };
  $("taskPhases").replaceChildren(...taskOverview.phases.map((phase) => {
    const node = document.createElement("li");
    const [label, tone] = phaseStates[phase.state] || phaseStates.unknown;
    node.dataset.phase = phase.state;
    node.append(el("strong", phase.label), el("span", label, `tag ${tone}`));
    if (phase.at) node.append(el("small", beijingTime(phase.at), "muted"));
    return node;
  }));
  renderTokenUsage();
}

function tokenRowsTable(title, rows) {
  const group = document.createElement("section");
  group.className = "token-group";
  group.append(el("h4", title));
  const table = document.createElement("table");
  const head = document.createElement("tr");
  ["名称", "输入", "输出", "缓存读"].forEach((label) => {
    const th = document.createElement("th");
    th.textContent = label;
    head.append(th);
  });
  table.createTHead().append(head);
  const body = table.createTBody();
  for (const row of rows) {
    const tr = document.createElement("tr");
    [row.name, row.input_tokens, row.output_tokens, row.cache_read_tokens].forEach((value, index) => {
      tr.append(el("td", index === 0 ? value : count(value), index === 0 ? "" : "mono"));
    });
    body.append(tr);
  }
  group.append(table);
  return group;
}

function renderTokenUsage() {
  if (!taskOverview) return;
  const usage = taskOverview.token_usage;
  const connected = stateData().artex?.connected;
  $("syncTokenUsage").disabled = syncingTokens || !taskOverview.task_id || !connected;
  $("tokenStats").hidden = !usage;
  text("tokenStatus", tokenMessage || (usage ? `ARTEX 任务累计 · 记录于 ${beijingTime(usage.recorded_at)}（北京时间）`
    : !taskOverview.task_id ? "该轮没有 ARTEX 任务。"
    : !connected ? "暂无用量记录。连接 ARTEX 后可同步已记录的用量。"
    : "正在读取该任务的 token 记录…"));
  const breakdown = $("tokenBreakdown");
  if (!usage) {
    $("tokenStats").replaceChildren();
    breakdown.hidden = true;
    breakdown.replaceChildren();
    const campaignId = taskOverview.campaign_id;
    if (taskOverview.task_id && connected && !syncingTokens && !autoSynced.has(campaignId)) {
      autoSynced.add(campaignId);
      window.setTimeout(() => {
        if (taskOverview?.campaign_id === campaignId && stateData().artex?.connected) syncTokenUsage();
      }, 0);
    }
    return;
  }
  const metrics = [
    ["输入", usage.input_tokens],
    ["输出", usage.output_tokens],
    ["输入 + 输出", usage.input_tokens + usage.output_tokens],
    ["缓存读取", usage.cache_read_tokens],
    ["缓存写入", usage.cache_write_tokens],
  ];
  $("tokenStats").replaceChildren(...metrics.map(([label, value]) => {
    const group = document.createElement("div");
    group.append(el("dt", label), el("dd", count(value)));
    return group;
  }));
  const groups = [];
  if (usage.workers?.length) groups.push(["按 worker", usage.workers]);
  if (usage.sessions?.length) groups.push(["按会话", usage.sessions]);
  breakdown.hidden = groups.length === 0;
  breakdown.replaceChildren(...groups.map(([title, rows]) => tokenRowsTable(title, rows)));
}

async function syncTokenUsage() {
  const campaignId = taskOverview?.campaign_id;
  if (!campaignId || syncingTokens) return;
  syncingTokens = true;
  tokenMessage = "正在读取 ARTEX 用量…";
  renderTokenUsage();
  try {
    const usage = await api(`/api/campaigns/${encodeURIComponent(campaignId)}/token-usage`, { method: "POST" });
    if (taskOverview?.campaign_id === campaignId) {
      taskOverview.token_usage = usage;
      tokenMessage = "";
    }
  } catch (cause) {
    if (taskOverview?.campaign_id === campaignId) tokenMessage = cause.message;
  } finally {
    syncingTokens = false;
    renderTokenUsage();
  }
}

export function init() {
  bindArchivePicker($("taskCampaign"), loadTaskOverview);
  $("syncTokenUsage").addEventListener("click", syncTokenUsage);
  $("taskTrace").addEventListener("click", () => {
    if (taskOverview) navigate("trace", { campaignId: taskOverview.campaign_id });
  });
}

export function onShow(params) {
  if (!params?.campaignId) return;
  chooseArchive(params.campaignId);
}

export function onState(state) {
  if (!state) return;
  loadTaskOverview();
}
