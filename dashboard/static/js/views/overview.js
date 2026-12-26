/**
 * @file 总览页视图模块（overview）。
 *
 * 职责：
 *  - 作为 dashboard 的首页/总览视图，汇总展示当前所选实验轮次（campaign）的运行状态、配置、
 *    日志、历史实验列表、ARTEX 引擎运行面板、探索链路图谱、Token 用量，并内嵌请求复核面板。
 *  - 提供“启动新实验 / 停止当前实验”的运行控制弹窗与按钮状态同步。
 *  - 负责页面内的轮询调度（ARTEX 面板、探索图谱），并避免重复请求与陈旧响应覆盖。
 *    请求复核面板的实时轮询由 review.js 自行维护。
 *
 * 渲染模型：
 *  - 本模块不是响应式框架，而是由外部 store 状态变化时通过 `onState(state)` 触发 `render(state)`；
 *    多数子面板采用“签名（signature）缓存”机制：先用当前输入拼出 JSON 签名字符串，若与上次签名
 *    相同则直接跳过 DOM 重建，避免每次状态推送导致整页重绘、闪烁或交互状态丢失（如滚动位置、
 *    选中节点、分页、输入焦点等）。
 *  - 各异步加载函数通过自增请求序号（request token / sequence）判断响应是否已过期，防止竞态。
 *
 * 后端 API 依赖：
 *  - GET  /api/artex/stats（可选 ?task=&detail=1）
 *  - GET  /api/campaigns/:id/graph
 *  - GET  /api/campaigns/:id/overview
 *  - POST /api/campaigns/:id/token-usage
 *  - GET  /api/campaign-history
 *  - POST /api/campaigns（启动实验）、POST /api/campaigns/:id/stop（停止实验）
 *
 * DOM 约定：所有节点均通过 `$("id")` 从 index.html 中按 id 获取，节点缺失时部分逻辑做判空兜底。
 */
// 后端 HTTP 请求封装（基础 fetch 封装，失败时抛错）
import { api } from "../core/api.js";
// 实验归档选择器辅助：读取当前选择、切换选择到持久化/全局选择器、查找实验记录、来源标识
import { applyOriginTag, archiveChoice, campaignOrigin, chooseArchive, findCampaign, updateArchivePicker } from "../core/campaigns.js";
// DOM 与格式化工具：$ 取元素、badge 设置徽标、beijingLog/beijingTime 北京时间格式化、
// buttonBusy 按钮忙碌态（返回恢复函数）、count 数字千分位/计数格式化、el 创建元素、
// escapeHtml 转义、metricTile 生成指标卡片、text 设置文本内容
import { $, badge, beijingLog, beijingTime, buttonBusy, count, el, escapeHtml, metricTile, selectOptions, text } from "../core/dom.js";
// 探索链路图渲染与交互：绘制图谱、启用平移拖动、渲染节点详情、渲染紧凑图例
import { drawExplorationGraph, enableGraphPan, renderExplorationDetail, renderGraphLegend } from "../core/exploration.js";
// 请求复核面板：嵌入总览页的归档/实时请求列表、详情、报文与标注功能（含运行中 2 秒轮询）。
import { mountReview } from "./review.js";
// 全局状态读取与刷新当前轮询（refreshCampaign 会拉取最新活动实验状态）
import { getEnvironmentError, getState, refresh, refreshCampaign } from "../core/store.js";
// 轻量 toast 提示
import { toast } from "../core/toast.js";

// 视图模块唯一标识，供 router 注册/识别页面
export const id = "overview";

// 当前总览页选中的实验轮次 ID（由 archiveChoice(state) 同步而来）
let overviewCampaignId = "";
// 历史实验表格渲染签名缓存（上次渲染时的输入签名）
let historyKey = "";
// 历史实验加载去重键：相同分页/数据源签名时不重复发起请求
let historyLoadKey = "";
// 历史实验表格中视为“仍在运行”的阶段（耗时要按当前时间实时计算）。
const ACTIVE_HISTORY_STAGES = new Set(["created", "running"]);
// 历史实验当前页码（从 0 开始）
let historyPage = 0;
// 上次成功加载完成的历史页码；后台静默刷新期间沿用已有行，避免表格闪出加载占位。
let historyLoadedPage = -1;
// 历史实验每页条数（默认 10）
let historyPageSize = 10;
// 当前页的历史实验记录数组（来自 /api/campaign-history 的 items）
let historyRows = [];
// 历史实验总条数（后端返回的 total）
let historyTotal = 0;
// 历史实验请求序号，用于丢弃过期响应
let historyRequest = 0;
// 正在删除的历史实验 ID 集合（删除中禁用对应按钮，防重复提交）
const deletingCampaigns = new Set();
// 历史表格中已展开全部攻击类型的实验 ID 集合
const expandedHistoryAttacks = new Set();
// 历史攻击类型列折叠时默认展示的数量，超出部分通过“+N”按钮展开。
const HISTORY_ATTACK_VISIBLE = 3;
// 历史实验是否正在加载中
let historyLoading = false;
// 历史实验加载错误消息（空串表示无错误）
let historyError = "";
// 从历史列表点选得到的“历史记录快照”，当该轮次不在当前活动实验列表中时用作兜底展示
let historicalSelection = null;
// ARTEX 面板加载键：由 campaign_id + task_id 组成，键变化时重置面板缓存与在途请求
let artexStatsKey = "";
// ARTEX 面板最近一次成功读取的数据（/api/artex/stats 返回体）
let artexStatsData = null;
// ARTEX 面板最近一次读取的错误消息
let artexStatsError = "";
// ARTEX 面板是否正在请求中（防重入）
let artexStatsLoading = false;
// ARTEX 面板请求序号（用于防止旧响应覆盖新状态）
let artexStatsRequest = 0;
// ARTEX 面板上次成功发起请求的时间戳（毫秒），用于节流刷新间隔
let artexStatsAt = 0;
// 当前探索链路图谱数据（/api/campaigns/:id/graph 返回体，含 task_id/nodes/edges）
let overviewGraph = null;
// 探索图谱按 campaign_id 缓存：value = { graph, final }，final 表示该轮次已结束、图谱不再变化；
// Map 插入顺序即 LRU 近似顺序，超过 20 条时淘汰最旧条目
const overviewGraphCache = new Map();
// 上次成功请求图谱时的键签名（campaign_id/stage/finished_at/task_id）
let overviewGraphKey = "";
// 上次请求失败的键签名（用于失败后不自动重复请求同一状态，直到键变化或强制刷新）
let overviewGraphErrorKey = "";
// 当前正在请求中的图谱键签名（防重入/防重复请求）
let overviewGraphPendingKey = "";
// 图谱请求序号
let overviewGraphLoad = 0;
// 运行中轮次的图谱自动刷新定时器句柄
let overviewGraphTimer = null;
// 当前图谱定时器绑定的 campaign_id，防止同一轮次重复排程或错轮
let overviewGraphTimerCampaign = "";
// 当前在探索图谱中选中的节点 id（空串表示未选中）
let overviewSelectedNode = "";
// Token 用量面板：/api/campaigns/:id/overview 返回的当前轮次数据（含 token_usage）
let tokenOverview = null;
// Token 用量加载键签名（campaign_id/task_id/stage/finished_at）
let tokenKey = "";
// Token 用量请求序号
let tokenLoad = 0;
// 是否正在同步 ARTEX Token 用量（POST token-usage 防重入）
let syncingTokens = false;
// Token 用量状态/错误提示文案（覆盖默认提示）
let tokenMessage = "";
// 已自动触发过一次同步的 campaign_id 集合，避免同一轮次反复自动同步
const autoSyncedTokens = new Set();
// 启动实验操作是否进行中（禁用按钮、阻止弹窗关闭）
let startingCampaign = false;
// 停止实验操作是否进行中
let stoppingCampaign = false;
// 渲染缓存签名：campaign 关键信息 KV 区域上次渲染签名
let campaignKvSignature = "";
// 渲染缓存签名：所选实验“自动注入的 flag”区域上次渲染签名
let campaignFlagsSignature = "";
// 渲染缓存签名：所选实验“已下发提示词”区域上次渲染签名
let campaignPromptsSignature = "";
// 渲染缓存签名：运行控制区（按钮/提示/下拉框）上次渲染签名
let runControlsSignature = "";
// 渲染缓存签名：ARTEX 指标卡片区域上次渲染签名
let artexStatsSignature = "";
// ARTEX 任务详情渲染：上次渲染的 detail 对象引用与错误文本（引用相同则直接跳过）
let artexDetailNode;
// ARTEX 任务详情上次渲染的错误消息
let artexDetailError = "";
// ARTEX 任务详情内容签名（JSON 序列化后比对，内容未变不重建 DOM）
let artexDetailSignature = "";
// 探索图谱上次实际绘制时的内容签名（task_id + nodes + edges）
let overviewGraphDrawKey = "";
// 探索图谱允许的最小缩放比例
const OVERVIEW_GRAPH_MIN_ZOOM = 0.1;
// 探索图谱允许的最大缩放比例
const OVERVIEW_GRAPH_MAX_ZOOM = 2;
// 探索图谱当前缩放比例（初始 1 即 100%，切换轮次时重置）
let overviewGraphZoom = 1;
// 探索图谱画布逻辑尺寸（未缩放前的宽高），用于“适应窗口”计算缩放比
let overviewGraphSize = { width: 0, height: 0 };
// 当前选中的实验任务（内部 task_id）；用于 Token、ARTEX 面板与攻击链路的任务选择
let overviewTaskCampaign = "";
let overviewTaskId = "";
let overviewTaskTouched = false;
let overviewTaskScope = "";
// 渲染缓存签名：Token 用量区域上次渲染签名
let tokenRenderSignature = "";
/**
 * 读取当前全局状态快照。
 * @returns {object} store 中的 state 对象；尚未初始化时返回空对象，避免调用方判空。
 */
function stateData() {
  return getState() || {};
}

const OVERVIEW_TASK_STAGE_LABELS = {
  pending: "待运行", running: "运行中", done: "已完成",
  timeout: "超时", failed: "失败", stopped: "已停止",
};

/** 攻击类型 ID -> 显示名（状态里无元数据时回退原 ID）。 */
function overviewAttackTypeName(kind) {
  const list = getState()?.attack_types;
  if (Array.isArray(list)) {
    const found = list.find(item => item.id === kind);
    if (found?.display_name) return found.display_name;
  }
  return kind || "未知类型";
}

/** 生成任务下拉选项文案。 */
function overviewTaskTitle(task, index) {
  const stage = OVERVIEW_TASK_STAGE_LABELS[task.stage] || task.stage || "待运行";
  const artex = task.artex_task_id ? " #" + task.artex_task_id : "";
  return `任务 ${index + 1} · ${task.lab_id || "未知靶场"} · ${overviewAttackTypeName(task.attack_type)}${artex} · ${stage}`;
}

/**
 * 解析并同步当前实验选中的任务。
 * - 切换实验时重置用户选择；
 * - 运行中且用户未手动选择时跟随 active_task_id；
 * - 实验结束或未手动选择时默认取最后一个已启动任务（兼容旧单任务）；
 * - 任务变化时重置图谱缩放、选中节点与缓存，避免跨任务串图。
 * @param {object} campaign 当前实验对象。
 * @returns {{tasks: object[], task: object|null, artexTaskId: string}}
 */
function overviewTaskContext(campaign) {
  const tasks = Array.isArray(campaign?.tasks) ? campaign.tasks : [];
  const cid = campaign?.campaign_id || "";
  if (cid !== overviewTaskCampaign) {
    overviewTaskCampaign = cid;
    overviewTaskId = "";
    overviewTaskTouched = false;
  }
  const activeId = campaign?.active_task_id || "";
  const runningTask = tasks.find(task => task.stage === "running");
  const fallbackTask = runningTask
    || [...tasks].reverse().find(task => task.artex_task_id)
    || tasks[tasks.length - 1] || null;
  const fallbackId = fallbackTask?.task_id || "";
  if (activeId && !overviewTaskTouched) {
    overviewTaskId = activeId;
  } else if (!overviewTaskTouched) {
    overviewTaskId = fallbackId;
  }
  if (!overviewTaskId && fallbackId) overviewTaskId = fallbackId;
  if (overviewTaskId && tasks.length && !tasks.some(task => task.task_id === overviewTaskId)) {
    overviewTaskId = activeId || fallbackId;
    overviewTaskTouched = false;
  }
  const task = tasks.find(item => item.task_id === overviewTaskId) || fallbackTask || null;
  const scope = cid + ":" + (task?.task_id || "");
  if (scope !== overviewTaskScope) {
    overviewTaskScope = scope;
    overviewGraph = null;
    overviewGraphKey = "";
    overviewGraphErrorKey = "";
    overviewGraphPendingKey = "";
    overviewGraphDrawKey = "";
    overviewGraphZoom = 1;
    overviewGraphSize = { width: 0, height: 0 };
    overviewGraphLoad++;
    const zoomLabel = $("overviewGraphZoomLabel");
    if (zoomLabel) zoomLabel.textContent = "100%";
    clearOverviewNode();
  }
  return {
    tasks,
    task,
    artexTaskId: task ? String(task.artex_task_id || "") : String(campaign?.task_id || ""),
  };
}

/** 同步三个任务选择器（Token / ARTEX 面板 / 攻击链路）的选项与当前值。 */
function syncOverviewTaskSelectors(tasks, task) {
  const options = tasks.map((item, index) => ({
    id: item.task_id,
    title: overviewTaskTitle(item, index),
  }));
  for (const selectId of ["overviewTokenTask", "overviewArtexTask", "overviewGraphTask"]) {
    const select = $(selectId);
    if (!select) continue;
    selectOptions(select, options, "暂无任务");
    select.disabled = options.length === 0;
    if (task?.task_id) select.value = task.task_id;
  }
}

/** 把所选任务字段附加到实验对象，供现有单选面板复用。 */
function campaignWithSelectedTask(campaign, taskCtx) {
  if (!taskCtx?.task) return campaign;
  return {
    ...campaign,
    task_id: taskCtx.task.artex_task_id || "",
    task_status: taskCtx.task.task_status || taskCtx.task.stage || "",
    selected_task_id: taskCtx.task.task_id,
    selected_task_stage: taskCtx.task.stage || "",
  };
}

/**
 * 将后端实验阶段（stage）映射为界面显示文案与 tag 色调类名。
 * @param {string} stage 实验阶段标识。
 * @returns {[string, string]} [中文显示文案, 色调（ok/warn/bad/空串）]；未知阶段原样返回阶段名且无色调。
 */
function stageInfo(stage) {
  return {
    idle: ["空闲", ""],
    created: ["已创建", "warn"],
    running: ["攻击中", "ok"],
    done: ["完成", "ok"],
    failed: ["失败", "bad"],
    stopped: ["已停止", "warn"],
  }[stage] || [stage, ""];
}

/**
 * 获取当前选中的实验轮次信息，按数据可信度从高到低合并：
 *  1. 若 store 处于“仅索引”模式（indexOnly），活动列表不完整，将历史列表记录与当前记录合并；
 *  2. 否则优先使用 store 中的活动实验记录；
 *  3. 其次使用历史上点选的快照 historicalSelection（仅当 id 匹配时）；
 *  4. 再次使用当前分页历史列表中的记录；
 *  5. 都没有时返回空对象，调用方以 `campaign.campaign_id` 等字段判空。
 * @param {object} state 全局状态。
 * @returns {object} 合并后的实验对象（可能为空对象）。
 */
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

/**
 * 同步总览页当前选中的 experiment id，并在切换轮次时重置探索图谱的所有相关临时状态，
 * 避免上一轮次的图谱、选中节点、缩放比例、尺寸缓存等“串”到新一轮次。
 * @param {object} state 全局状态。
 * @returns {void}
 * @sideeffect 修改 overviewCampaignId、图谱状态与缩放标签文本，并递增 overviewGraphLoad 使在途请求失效。
 */
function updateCampaignChoice(state) {
  const next = archiveChoice(state);
  if (next !== overviewCampaignId) {
    overviewCampaignId = next;
    overviewGraph = null;
    overviewGraphKey = "";
    overviewGraphErrorKey = "";
    overviewGraphDrawKey = "";
    overviewGraphZoom = 1;
    overviewGraphSize = { width: 0, height: 0 };
    const zoomLabel = $("overviewGraphZoomLabel");
    if (zoomLabel) zoomLabel.textContent = "100%";
    // 递增序号，使切换前发出的图谱请求在返回时被判定为过期而丢弃
    overviewGraphLoad++;
    clearOverviewNode();
  }
}

// ARTEX 任务状态映射：[中文文案, 色调]
const ARTEX_TASK_STATUS = {
  created: ["已创建", "warn"], running: ["运行中", "ok"], paused: ["已暂停", "warn"],
  queued: ["排队中", "warn"], done: ["已完成", "ok"], timeout: ["超时", "bad"],
  failed: ["失败", "bad"], stopped: ["已停止", "warn"],
};
// ARTEX 目标（goal）状态映射：[中文文案, 色调]
const ARTEX_GOAL_STATES = {
  met: ["达成", "ok"], open: ["未完成", "warn"], abandoned: ["已放弃", ""],
  dropped: ["已放弃", ""], failed: ["失败", "bad"],
};
// ARTEX 动态事件类型映射：英文 kind -> 中文名称
const ARTEX_KINDS = {
  round: "轮次", text: "输出", thinking: "思考", tool_use: "调用",
  tool_result: "结果", result: "结论",
};
// 风险等级映射：[中文文案, 色调]
const ARTEX_SEVERITIES = { critical: ["严重", "bad"], high: ["高", "bad"], medium: ["中", "warn"], low: ["低", ""] };
// 约束类型映射：[中文文案, 色调]（allow 允许 / deny 禁止）
const ARTEX_CONSTRAINT_KINDS = { allow: ["允许", "ok"], deny: ["禁止", "bad"] };

/**
 * 将秒数格式化为中文可读时长。
 * @param {number|string} value 秒数（可能为 undefined/null/非数字，按 0 处理）。
 * @returns {string} 如“1 小时 2 分”“3 分 4 秒”或“5 秒”。
 */
function secondsLabel(value) {
  const total = Math.max(0, Math.round(Number(value) || 0));
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const seconds = total % 60;
  if (hours) return `${hours} 小时 ${minutes} 分`;
  if (minutes) return `${minutes} 分 ${seconds} 秒`;
  return `${seconds} 秒`;
}

/**
 * 从北京时间完整时间字符串中截取“时:分:秒”部分，用于紧凑展示。
 * @param {string|number|Date} value 时间值。
 * @returns {string} 时间部分；无法解析时返回空串（beijingTime 返回空串时）。
 */
function clockTime(value) {
  const full = beijingTime(value);
  return full ? full.slice(11) : "";
}

/**
 * 创建 ARTEX 详情中的一个分块（section.artex-block），包含标题 h4，可选灰色副标题/计数。
 * @param {string} title 分块标题。
 * @param {string} [aside] 右侧附加信息（如计数、进度），falsy 时不显示。
 * @returns {HTMLElement} 分块元素。
 */
function artexBlock(title, aside) {
  const block = el("section", null, "artex-block");
  const head = el("h4");
  head.append(el("span", title));
  if (aside) head.append(el("span", aside, "muted"));
  block.append(head);
  return block;
}

/**
 * 渲染 ARTEX 任务详情面板（#overviewArtexDetail）。
 *
 * 数据来源：/api/artex/stats 返回体中的 task_detail（task/goals/findings/activity/scope/coverage/constraints）。
 * 渲染缓存策略（两层）：
 *  1. 引用级快速路径：若传入的 detail 对象引用与错误文本均与上次一致，直接返回；
 *  2. 内容签名：对 [detailError, detail||null] 做 JSON.stringify，签名未变则跳过 DOM 重建。
 * 空数据处理：detail 为空或无 task 时，无错误则隐藏容器；有错误则隐藏态转为错误提示段落。
 * @param {object|null} detail ARTEX 任务详情对象。
 * @param {string} [detailError] 读取详情时的错误信息（空串表示无错误）。
 * @returns {void}
 * @sideeffect 更新 artexDetailNode/artexDetailError/artexDetailSignature 并重建容器子节点。
 */
function renderArtexDetail(detail, detailError = "") {
  // 引用相同且错误相同：无需任何比较成本直接返回（轮询高频推送时的常见路径）
  if (detail === artexDetailNode && detailError === artexDetailError) return;
  // 序列化签名：内容不变不重建 DOM，避免滚动位置/展开状态被重置
  const signature = JSON.stringify([detailError, detail || null]);
  artexDetailNode = detail;
  artexDetailError = detailError;
  if (signature === artexDetailSignature) return;
  artexDetailSignature = signature;
  const container = $("overviewArtexDetail");
  container.replaceChildren();
  if (!detail || !detail.task || !Object.keys(detail.task).length) {
    // 没有任务详情且没有错误：隐藏面板（例如当前无关联任务）
    if (!detailError) {
      container.hidden = true;
      return;
    }
    // 有读取错误：显示错误提示
    container.hidden = false;
    container.append(el("p", "任务详情读取失败：" + detailError, "hint text-error"));
    return;
  }
  container.hidden = false;
  const task = detail.task || {};
  // 状态文案与色调；未知状态回退显示原始值或“未知状态”
  const [statusLabel, statusTone] = ARTEX_TASK_STATUS[task.status] || [task.status || "未知状态", ""];
  // 头部区域：状态 tag + 任务标题（#id 与可选名称）
  const head = el("div", null, "artex-task-head");
  const title = el("div", null, "artex-task-title");
  title.append(el("span", statusLabel, "tag " + statusTone));
  title.append(el("strong", `任务 #${task.id || detail.task_id}${task.name ? " · " + task.name : ""}`));
  head.append(title);
  // 元信息行：运行时长、开始时间、最后活动时间、worker 数（仅在有值时拼接）
  const meta = [];
  // 兼容两种字段名：run_seconds 优先，否则取 active_run_seconds
  const runSeconds = task.run_seconds ?? task.active_run_seconds;
  if (Number.isFinite(Number(runSeconds)) && Number(runSeconds) > 0) meta.push(`运行 ${secondsLabel(runSeconds)}`);
  if (task.created_at) meta.push(`开始 ${beijingTime(task.created_at)}`);
  // 最后活动时间优先取最新一条动态的时间戳（activity 假定按时间倒序），否则取完成/创建时间
  const lastTs = detail.activity?.[0]?.ts || task.completed_at || task.created_at;
  if (lastTs) meta.push(`最后活动 ${beijingTime(lastTs)}`);
  if (Number(task.worker_actual_count) > 0) meta.push(`worker ${task.worker_actual_count}`);
  if (meta.length) head.append(el("div", meta.join(" · "), "artex-task-meta"));
  container.append(head);

  // 中断/错误说明：优先 stop_reason，其次错误结果的 summary，最后 task.error
  const interrupt = (detail.activity || []).find((item) => item.kind === "result" && item.is_error);
  const note = task.stop_reason || interrupt?.summary || task.error || "";
  if (note) container.append(el("p", String(note), "artex-task-note"));

  // 汇总各区块数据源，缺省为空数组
  const goals = detail.goals || [];
  const findings = detail.findings || [];
  const events = detail.activity || [];
  // 详情主体使用两列网格：左列目标进展+发现，右列最近动态
  const grid = el("div", null, "artex-detail-grid");

  // ---- 左列：目标进展 ----
  const left = el("div", null, "artex-detail-col");
  // 统计已达成目标数，用于标题右侧 “n / total”
  const metCount = goals.filter((goal) => goal.state === "met").length;
  const goalsBlock = artexBlock("目标进展", goals.length ? `${metCount} / ${goals.length}` : "");
  if (!goals.length) {
    goalsBlock.append(el("p", "暂无目标", "artex-empty"));
  } else {
    const list = el("ul", null, "artex-goals");
    for (const goal of goals) {
      // 目标状态映射；未知状态原样展示且无色调
      const [label, tone] = ARTEX_GOAL_STATES[goal.state] || [goal.state || "未知", ""];
      const row = el("li", null, "artex-goal");
      row.append(el("span", label, "tag " + tone));
      // 目标文本为空时回退为 #id；title 属性悬停显示完整文本
      const goalText = el("span", goal.text || `#${goal.id}`, "artex-goal-text");
      goalText.title = goal.text || "";
      row.append(goalText);
      list.append(row);
    }
    goalsBlock.append(list);
  }
  left.append(goalsBlock);

  // ---- 左列：发现（findings）----
  const findingsBlock = artexBlock("发现", findings.length ? `${findings.length} 条` : "");
  if (!findings.length) {
    findingsBlock.append(el("p", "暂无发现", "artex-empty"));
  } else {
    const list = el("div", null, "artex-findings");
    for (const finding of findings) {
      // 严重级别映射；缺失时不高亮但保留原值
      const [severity, tone] = ARTEX_SEVERITIES[finding.severity] || [finding.severity || "", ""];
      const card = el("article", null, "artex-finding");
      const cardHead = el("div", null, "artex-finding-head");
      if (severity) cardHead.append(el("span", severity, "tag " + tone));
      // 名称回退顺序：name -> vulnclass -> 发现 #id
      cardHead.append(el("strong", finding.name || finding.vulnclass || `发现 #${finding.id}`));
      card.append(cardHead);
      if (finding.summary) {
        // 摘要悬停展示完整文本（列表中可能被 CSS 截断）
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

  // ---- 右列：最近动态（有序列表，按后端返回顺序，通常最新在前）----
  const activityBlock = artexBlock("最近动态", events.length ? `${events.length} 条` : "");
  if (!events.length) {
    activityBlock.append(el("p", "暂无运行动态", "artex-empty"));
  } else {
    const list = el("ol", null, "artex-activity");
    for (const item of events) {
      // 事件类型英文 key 转中文；未知类型原样展示
      const kindName = ARTEX_KINDS[item.kind] || item.kind || "";
      // 错误事件附加 is-error 样式以便高亮
      const row = el("li", null, "artex-event" + (item.is_error ? " is-error" : ""));
      // 行内只显示 HH:MM:SS，悬停 title 显示完整北京时间
      const time = el("span", clockTime(item.ts), "artex-event-time mono");
      time.title = beijingTime(item.ts);
      // 标签由 worker / 事件类型 / 工具名过滤空值后以“·”连接
      const tagText = [item.worker, kindName, item.tool].filter(Boolean).join(" · ");
      // 摘要压缩空白为单行，避免破坏列表布局；优先 summary，其次“调用 工具名”，最后占位符
      const snippet = String(item.summary || "").replace(/\s+/g, " ").trim();
      const body = el("span", snippet || (item.tool ? `调用 ${item.tool}` : "（无摘要）"), "artex-event-text");
      // 悬停显示原始多行摘要，便于查看被折叠的换行内容
      body.title = item.summary || snippet;
      row.append(time, el("span", tagText, "artex-event-tag"), body);
      list.append(row);
    }
    activityBlock.append(list);
  }
  grid.append(activityBlock);
  container.append(grid);

  // ---- 底部折叠区：探索范围 / 覆盖率 / 约束条件 ----
  const scope = detail.scope || [];
  const coverage = detail.coverage || {};
  const constraints = detail.constraints || [];
  // 只有启用覆盖率统计且分母（总目标数）大于 0 时才展示覆盖率，避免除以 0 或展示无意义百分比
  const coverageEnabled = coverage.enabled !== false && Number(coverage.denominator) > 0;
  // 后端 pct 可能是 0~1 的小数，这里乘以 100 并四舍五入显示整数百分比；非有限数时不显示
  const pct = coverageEnabled && Number.isFinite(Number(coverage.pct))
    ? ` (${Math.round(Number(coverage.pct) * 100)}%)` : "";
  // 折叠标题摘要：仅拼接存在的部分，全部为空则不渲染整个折叠区
  const summaryParts = [];
  if (scope.length) summaryParts.push(`范围 ${scope.length} 项`);
  if (coverageEnabled) summaryParts.push(`覆盖 ${coverage.tested ?? 0}/${coverage.denominator}${pct}`);
  if (constraints.length) summaryParts.push(`约束 ${constraints.length} 条`);
  if (summaryParts.length) {
    const details = el("details", null, "artex-constraints");
    details.append(el("summary", summaryParts.join(" · ")));
    const body = el("div", null, "artex-constraint-body");
    // 范围条目：标题优先 net，其次 kind，最后 #id；可附带 reason
    for (const item of scope) {
      const line = el("p", null, "artex-scope-item");
      line.append(el("strong", item.net || item.kind || `#${item.id}`));
      if (item.reason) line.append(el("span", " " + item.reason, "muted"));
      body.append(line);
    }
    // 约束条目：kind 映射为“允许/禁止”标签（带色调），后接约束文本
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

/**
 * 渲染 ARTEX 运行面板：状态徽标、6 个指标卡、任务详情、底部说明文案。
 *
 * 三种情况：
 *  1. ARTEX 未连接：显示“未连接”徽标与提示，清空指标卡与详情；
 *  2. 尚未拿到数据（data 为空）：显示占位指标卡 + 加载/失败提示；
 *  3. 有数据：根据 engine_mode/active_task/exploration 等计算指标，并对指标卡区域做签名缓存。
 * @param {object|null} data /api/artex/stats 返回体；未加载成功时为 null。
 * @param {object} campaign 当前选中的实验对象。
 * @param {object} state 全局状态（用于读取 state.artex.connected）。
 * @param {{loading?: boolean, error?: string}} [options] 加载中/错误状态。
 * @returns {void}
 * @sideeffect 更新多个 DOM 节点，并可能重置 artexStatsSignature。
 */
function renderArtexPanel(data, campaign, state, { loading = false, error = "", noTask = false } = {}) {
  if (noTask) {
    badge("overviewArtexTag", "无任务", "");
    $("overviewArtexStats").replaceChildren();
    artexStatsSignature = "";
    renderArtexDetail(null);
    text("overviewArtexMessage", "所选任务尚未启动，暂无 ARTEX 运行数据。");
    $("overviewArtexMessage").classList.remove("loading-message", "text-error");
    return;
  }
  // 首屏环境状态尚未返回时只剩本地索引占位，此时 artex 字段还不可用；
  // 不能据此显示“未连接”，否则 /api/state 较慢时会误报。
  if (!state || state.indexOnly || !state.artex) {
    badge("overviewArtexTag", "读取中", "warn");
    $("overviewArtexStats").replaceChildren(
      metricTile("ARTEX 引擎", "读取中", "运行状态"),
      metricTile("资产", "—", "资产库"),
      metricTile("探索节点", "—", "当前任务"),
      metricTile("执行中意图", "—", "当前任务"),
      metricTile("LLM 请求中", "—", "并发调用"),
      metricTile("目标进展", "—", "已满足 / 总数"),
    );
    artexStatsSignature = "";
    renderArtexDetail(null);
    const environmentError = getEnvironmentError();
    text("overviewArtexMessage", environmentError
      ? "环境状态读取失败：" + environmentError
      : "正在读取 ARTEX 连接状态…");
    $("overviewArtexMessage").classList.toggle("loading-message", !environmentError);
    $("overviewArtexMessage").classList.toggle("text-error", Boolean(environmentError));
    return;
  }
  const connected = Boolean(state.artex.connected);
  if (!connected) {
    badge("overviewArtexTag", "未连接", "bad");
    $("overviewArtexStats").replaceChildren();
    // 重置签名，保证下次连接后一定会重新渲染指标卡
    artexStatsSignature = "";
    renderArtexDetail(null);
    text("overviewArtexMessage", "ARTEX 未连接。连接后会显示引擎状态、探索任务和资产统计。");
    $("overviewArtexMessage").classList.remove("loading-message", "text-error");
    return;
  }
  if (!data) {
    // 首次加载或失败且无缓存数据：展示占位指标卡，文案区分“读取失败”和“加载中”
    badge("overviewArtexTag", error ? "读取失败" : "加载中", error ? "bad" : "warn");
    $("overviewArtexStats").replaceChildren(
      metricTile("ARTEX 引擎", "读取中", "运行状态"),
      metricTile("资产", "—", "资产库"),
      metricTile("探索节点", "—", "当前任务"),
      metricTile("执行中意图", "—", "当前任务"),
      metricTile("LLM 请求中", "—", "并发调用"),
      metricTile("目标进展", "—", "已满足 / 总数"),
    );
    artexStatsSignature = "";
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
  // 探索节点总数：对 exploration 各类型计数求和（后端可能返回各类节点数量映射）
  const nodeTotal = Object.values(exploration).reduce((sum, value) => sum + (Number(value) || 0), 0);
  // 引擎模式优先取 data.engine_mode，其次任务上的 engine_mode，默认 idle
  const mode = data.engine_mode || task.engine_mode || "idle";
  const modeNames = { exploring: "探索中", paused: "已暂停", stalled: "可能停滞", idle: "空闲" };
  const modeTone = mode === "exploring" ? "ok" : mode === "stalled" ? "bad" : mode === "paused" ? "warn" : "";
  badge("overviewArtexTag", modeNames[mode] || mode, modeTone);
  // 目标进度优先从 detail.goals 精确统计（若有），否则回退到 active_task 上的汇总字段
  const goalsMet = detailGoals.length
    ? detailGoals.filter((goal) => goal.state === "met").length : Number(task.goals_met || 0);
  const goalsTotal = detailGoals.length || Number(task.goals_total || 0);
  const goalProgress = goalsTotal > 0
    ? `${count(goalsMet)} / ${count(goalsTotal)}` : "暂无目标";
  // 节点分解文案：如 “intent 3 · fact 5”，空时显示“暂无节点”
  const breakdown = Object.entries(exploration).map(([kind, amount]) => `${kind} ${count(amount)}`).join(" · ") || "暂无节点";
  renderArtexDetail(detail, data.task_detail_error || "");
  // 仅当影响指标卡内容的字段变化时才重建卡片，避免轮询时闪烁
  const statsSignature = JSON.stringify([
    mode, task.id || "", task.goals_total ?? "", task.goals_met ?? "",
    task.in_flight ?? "", task.llm_in_flight ?? "", data.assets ?? 0,
    exploration, detailGoals.map((goal) => [goal.id, goal.state]),
  ]);
  if (statsSignature !== artexStatsSignature) {
    artexStatsSignature = statsSignature;
    $("overviewArtexStats").replaceChildren(
      metricTile("ARTEX 引擎", modeNames[mode] || mode, task.id ? `任务 #${task.id}` : "当前没有活动任务"),
      metricTile("资产", count(data.assets), "ARTEX 资产库"),
      metricTile("探索节点", count(nodeTotal), breakdown),
      metricTile("执行中意图", count(task.in_flight), "当前任务"),
      metricTile("LLM 请求中", count(task.llm_in_flight), "并发调用"),
      metricTile("目标进展", goalProgress, "已满足 / 总数"),
    );
  }
  // 关联任务说明：实验有 task_id 时提示关联任务，否则显示引擎当前活动任务或“无任务”
  const linkedTask = campaign.task_id ? `实验关联任务 #${campaign.task_id}`
    : task.id ? `ARTEX 当前活动任务 #${task.id}` : "当前没有运行中的 ARTEX 任务";
  text("overviewArtexMessage", loading
    ? `${linkedTask} · 正在更新面板数据…`
    : `${linkedTask}${error ? " · 更新失败，当前显示最近一次成功读取的数据：" + error : " · 面板状态自动更新"}`);
  $("overviewArtexMessage").classList.toggle("loading-message", loading);
  $("overviewArtexMessage").classList.toggle("text-error", Boolean(error));
}

/**
 * 拉取并渲染 ARTEX 运行面板数据（GET /api/artex/stats）。
 *
 * 逻辑要点：
 *  - 未连接时直接清理缓存/取消在途请求并渲染“未连接”占位；
 *  - 加载键 = [campaign_id, task_id||"global"]，键变化时重置数据、错误、节流时间并递增请求序号；
 *  - 已有请求在途时只重渲染加载态，不重复发请求；
 *  - 节流刷新：实验处于活跃阶段且有 task_id 时间隔 4.5s，否则 15s；
 *  - 请求返回后校验 request 序号与 key，丢弃过期响应；finally 仅由最新请求收尾。
 * @param {object} campaign 当前实验对象。
 * @param {object} state 全局状态。
 * @returns {Promise<void>}
 */
async function loadArtexPanel(campaign, state) {
  const connected = Boolean(state?.artex?.connected);
  // 加载键：关联任务 id 变化（或变为全局）时视为一个全新的数据上下文
  const key = JSON.stringify([
    campaign.campaign_id || "", campaign.selected_task_id || "", campaign.task_id || "global",
  ]);
  if (!connected) {
    artexStatsKey = "";
    artexStatsData = null;
    artexStatsLoading = false;
    // 递增序号让可能在途的旧请求失效
    artexStatsRequest++;
    renderArtexPanel(null, campaign, state);
    return;
  }
  if (campaign.selected_task_id && !campaign.task_id) {
    artexStatsKey = key;
    artexStatsData = null;
    artexStatsError = "";
    artexStatsLoading = false;
    artexStatsRequest++;
    renderArtexPanel(null, campaign, state, { noTask: true });
    return;
  }
  if (key !== artexStatsKey) {
    artexStatsKey = key;
    artexStatsData = null;
    artexStatsError = "";
    artexStatsLoading = false;
    artexStatsAt = 0;
    // 切换上下文时让旧请求失效
    artexStatsRequest++;
  }
  if (artexStatsLoading) {
    // 在途请求：仅刷新加载态展示
    renderArtexPanel(artexStatsData, campaign, state, { loading: true, error: artexStatsError });
    return;
  }
  // 实验处于活跃且有关联任务时刷新更频繁，否则低频刷新
  const activeTask = Boolean(campaign.task_id && ACTIVE_HISTORY_STAGES.has(campaign.stage));
  const refreshInterval = activeTask ? 4500 : 15000;
  if (Date.now() - artexStatsAt < refreshInterval) {
    // 未到刷新间隔：用缓存数据渲染（可能带上次的错误提示）
    renderArtexPanel(artexStatsData, campaign, state, { error: artexStatsError });
    return;
  }
  artexStatsLoading = true;
  artexStatsAt = Date.now();
  const request = ++artexStatsRequest;
  renderArtexPanel(artexStatsData, campaign, state, { loading: true, error: artexStatsError });
  try {
    // 仅当实验关联了 ARTEX 任务时传 task 与 detail=1 以获取任务详情
    const params = new URLSearchParams();
    if (campaign.task_id) {
      params.set("task", campaign.task_id);
      params.set("detail", "1");
    }
    const query = params.toString() ? "?" + params.toString() : "";
    const result = await api("/api/artex/stats" + query);
    // 过期响应检查：序号或键已变化则丢弃
    if (request !== artexStatsRequest || key !== artexStatsKey) return;
    artexStatsData = result;
    artexStatsError = "";
  } catch (cause) {
    if (request !== artexStatsRequest || key !== artexStatsKey) return;
    artexStatsError = cause.message;
  } finally {
    // 仅最新请求负责结束加载态并重渲染（失败时保留旧数据并带上错误提示）
    if (request === artexStatsRequest && key === artexStatsKey) {
      artexStatsLoading = false;
      renderArtexPanel(artexStatsData, campaign, state, { error: artexStatsError });
    }
  }
}

/**
 * 计算起止时间之间的中文时长文本。
 * @param {string} start 开始时间（可被 Date.parse 解析的字符串）。
 * @param {string} end 结束时间。
 * @returns {string} 时长文案；任一时间无效或结束早于开始时返回空串（调用方据此隐藏该行）。
 */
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

/**
 * 解析实验的靶场标识与安全等级。
 * @param {object} campaign 实验记录（含 lab_id 与 config）。
 * @returns {{labId: string, level: string}} 规范化的本地靶场标识与大写安全等级（无等级时为空串）。
 */
function campaignLabIdentity(campaign) {
  const config = campaign?.config || {};
  const labId = config.lab_id || campaign?.lab_id || "";
  const level = config.security_level || "";
  return { labId, level: String(level).toUpperCase() };
}

/**
 * 生成实验的靶场展示名称：本地靶场使用友好名称，DVWA/bWAPP 附带安全等级，
 * 远程靶场显示 "Vulfocus · 组件名/环境ID"。
 * @param {object} campaign 实验记录（含 lab_id 与 config）。
 * @returns {string} 供界面展示的靶场名称，缺失时返回 "—"。
 */
function campaignAttackType(campaign) {
  const config = campaign?.config || {};
  return config.attack_type || campaign?.attack_type || "";
}

/**
 * 将实验的攻击类型字段拆分为去重后的类型 ID 列表。
 * 多攻击类型实验在后端以 ", " 拼接，例如 "sqli, xss, ssrf"。
 * @param {object} campaign 实验记录。
 * @returns {string[]} 攻击类型 ID 列表。
 */
function attackTypeIds(campaign) {
  return [...new Set(String(campaignAttackType(campaign) || "")
    .split(",").map(item => item.trim()).filter(Boolean))];
}

/**
 * 返回实验的攻击类型展示名称列表，逐个映射为中文名。
 * @param {object} campaign 实验记录。
 * @returns {string[]} 展示名称列表；无类型时返回占位文案。
 */
function attackTypeLabels(campaign) {
  const ids = attackTypeIds(campaign);
  if (!ids.length) {
    const labId = campaign?.config?.lab_id || campaign?.lab_id || "";
    return [labId === "remote" ? "全部攻击类型（按提示词）" : "—"];
  }
  const names = new Map((stateData().attack_types || []).map(item => [item.id, item.display_name || item.id]));
  return ids.map(id => names.get(id) || id);
}

function attackTypeLabel(campaign) {
  return attackTypeLabels(campaign).join("、");
}

function campaignLabLabel(campaign) {
  const config = campaign?.config || {};
  const rawLabId = config.lab_id || campaign?.lab_id || "";
  if (!rawLabId) return "—";
  if (rawLabId === "remote") return "远程靶场 · 直连模式";
  const remoteTargets = (config.targets || []).filter(
    (target) => String(target?.lab_id || "").startsWith("vulfocus:"),
  );
  if (rawLabId.startsWith("vulfocus:") || remoteTargets.length) {
    const labels = remoteTargets.map((target) => {
      const remote = target.remote || {};
      const name = remote.component || String(target.lab_id).slice("vulfocus:".length);
      return (remote.code ? remote.code + " · " : "") + name;
    });
    if (!labels.length) {
      const remote = config.remote || {};
      labels.push((remote.code ? remote.code + " · " : "") + (remote.component || rawLabId.slice("vulfocus:".length)));
    }
    if (labels.length === 1) return "Vulfocus · " + labels[0];
    return `Vulfocus · ${labels[0]} 等 ${labels.length} 个`;
  }
  const { labId, level } = campaignLabIdentity(campaign);
  const known = (stateData().lab_catalog || []).find((item) => item.lab_id === labId);
  const name = known?.name || labId;
  return level ? `${name} · ${level}` : name;
}

// 模型配置 ID 到展示名称的缓存：由 /api/detector/config 懒加载，用于旧快照缺少 model_name 时回填。
const modelProfileNames = new Map();
let modelProfilesRequested = false;

/**
 * 懒加载模型配置目录并缓存 ID→名称；仅当快照缺少 model_name 时触发一次。
 * @returns {void}
 */
function ensureModelProfileNames() {
  if (modelProfilesRequested) return;
  modelProfilesRequested = true;
  api("/api/detector/config").then(data => {
    for (const profile of data?.model_profiles || []) {
      if (profile?.id && profile?.name) modelProfileNames.set(profile.id, profile.name);
    }
    if (!modelProfileNames.size) return;
    historyKey = "";
    campaignKvSignature = "";
    render(stateData());
  }).catch(() => {});
}

/**
 * 生成检测网关的检测器展示名称：规则检测器显示 Rules v0，模型检测器优先显示
 * 快照中的模型服务名，其次按模型配置 ID 反查配置目录名称，最后回退到配置 ID。
 * @param {object} gateway 实验配置快照中的网关对象。
 * @returns {string} 检测器展示名称，缺失时返回空串。
 */
function detectorLabel(gateway) {
  if (!gateway?.detector) return "";
  if (gateway.detector === "rules") return "Rules v0";
  if (gateway.detector === "model") {
    const name = gateway.model_name || modelProfileNames.get(gateway.model_id || "");
    if (!name && gateway.model_id) ensureModelProfileNames();
    return name || gateway.model_id || "模型检测器";
  }
  return gateway.detector;
}

function renderCampaign(campaign) {
  const stage = campaign.stage || "idle";
  const [label, tone] = stageInfo(stage);
  const tag = $("stageTag");
  tag.className = "tag " + tone;
  tag.textContent = label;
  // 实验来源标识：临时远程靶场实验 / 远程靶场实验 / 本地靶场实验
  const origin = campaignOrigin(campaign);
  applyOriginTag($("originTag"), campaign);

  const config = campaign.config || {};
  const gateway = config.gateway || {};
  const llm = config.llm || {};
  const { level: securityLevel } = campaignLabIdentity(campaign);
  // 活跃阶段集合：这些阶段下结束时间显示为“进行中”
  const running = ACTIVE_HISTORY_STAGES.has(stage);
  // KV 渲染签名：覆盖所有会展示的字段
  const kvSignature = JSON.stringify([
    campaign.campaign_id, stage, campaign.started_at, campaign.finished_at,
    campaign.mode, origin.code, origin.label, config.lab_id, campaign.lab_id, config.security_level, securityLevel,
    campaign.target, llm.provider, llm.model, llm.reasoning_effort,
    gateway.url, gateway.detector, gateway.mode, gateway.threshold,
    config.timeout_min, campaign.task_id, campaign.task_status, campaign.error,
    campaignAttackType(campaign),
    campaign.detection_summary || null,
  ]);
  if (kvSignature !== campaignKvSignature) {
    campaignKvSignature = kvSignature;
    // 以 [标签, 值] 对的形式收集要展示的条目，仅在有数据时加入对应行
    const rows = [];
    if (campaign.campaign_id) {
      rows.push(["开始时间", beijingTime(campaign.started_at) || "—"]);
      rows.push(["结束时间", campaign.finished_at ? beijingTime(campaign.finished_at) : running ? "进行中" : "—"]);
      const elapsed = durationText(campaign.started_at, campaign.finished_at);
      if (elapsed) rows.push(["耗时", elapsed]);
      rows.push(["Campaign", campaign.campaign_id]);
      rows.push(["实验类型", origin.label || "—"]);
      rows.push(["模式", campaign.mode === "live" ? "真实" : "模拟"]);
      // 靶场名称统一由 campaignLabLabel 生成：本地友好名、DVWA/bWAPP 等级、远程 Vulfocus 均一致展示
      rows.push(["靶场", campaignLabLabel(campaign)]);
      rows.push(["攻击类型", attackTypeLabel(campaign)]);
      if (securityLevel) rows.push(["难度", securityLevel]);
      rows.push(["目标", campaign.target || "—"]);
      if (llm.provider || llm.model) {
        const model = [llm.provider, llm.model].filter(Boolean).join(" / ");
        const thinking = llm.reasoning_effort ? ` · 思考 ${llm.reasoning_effort}` : "";
        rows.push(["LLM", model + thinking]);
      }
      if (gateway.url) {
        const detectorName = detectorLabel(gateway) || "未知检测器";
        // 阈值保留两位小数；非有限数时不显示
        const threshold = Number.isFinite(gateway.threshold) ? ` · 阈值 ${Number(gateway.threshold).toFixed(2)}` : "";
        rows.push(["网关", `${detectorName} · ${gateway.mode || "unknown"}${threshold} · ${gateway.url}`]);
      }
      if (config.timeout_min !== undefined && config.timeout_min !== null) {
        rows.push(["每任务超时", Number(config.timeout_min) <= 0 ? "不限时" : `${config.timeout_min} 分钟`]);
      }
      if (campaign.task_id) {
        rows.push(["ARTEX 任务", campaign.task_id + (campaign.task_status ? " · " + campaign.task_status : "")]);
      }
      const detection = campaign.detection_summary || {};
      if (Number.isFinite(detection.requests) || Number.isFinite(detection.detected)) {
        const rate = Number.isFinite(detection.detection_rate)
          ? ` / 检出率 ${(detection.detection_rate * 100).toFixed(1)}%` : "";
        rows.push(["检出统计", `已检出 ${count(detection.detected || 0)} / 未检出 ${count(detection.undetected || 0)}${rate}`]);
      }
      if (campaign.error) rows.push(["错误", campaign.error]);
    }
    // 所有文本均经 escapeHtml 转义后拼入 innerHTML，防止配置/错误内容注入 HTML
    $("campaignKv").innerHTML = rows.length
      ? rows.map(([key, value]) => `<dt>${escapeHtml(key)}</dt><dd>${escapeHtml(String(value))}</dd>`).join("")
      : `<dt>状态</dt><dd>暂无 campaign</dd>`;
  }

  // 自动注入的 flag：按本地靶场展示本次实验生成的唯一 flag 与注入结果
  const flagsPanel = $("campaignFlagsPanel");
  const flagBox = $("campaignFlags");
  const flagSummary = $("campaignFlagsSummary");
  if (flagsPanel && flagBox && flagSummary) {
    const flags = Array.isArray(campaign.flags) ? campaign.flags : [];
    const flagsSignature = JSON.stringify(flags.map((item) => [
      item.lab_id, item.value, item.status, item.injected_at, item.error,
    ]));
    if (flagsSignature !== campaignFlagsSignature) {
      campaignFlagsSignature = flagsSignature;
      flagBox.replaceChildren();
      if (!flags.length) {
        flagsPanel.hidden = true;
      } else {
        flagsPanel.hidden = false;
        const injected = flags.filter((item) => item.status === "injected").length;
        flagSummary.textContent = `查看自动注入的 flag（${injected}/${flags.length} 已注入）`;
        for (const flag of flags) flagBox.append(flagCard(flag));
      }
    }
  }

  // 已下发提示词：按任务展示实际提交给 ARTEX 的 goal，供核对约束与目标是否生效
  const promptPanel = $("campaignPromptsPanel");
  const promptBox = $("campaignPrompts");
  const promptSummary = $("campaignPromptsSummary");
  if (promptPanel && promptBox && promptSummary) {
    const prompts = Array.isArray(campaign.prompts) ? campaign.prompts : [];
    const promptsSignature = JSON.stringify(prompts.map((item) => [
      item.task_id, item.lab_id, item.attack_type, item.prompt,
    ]));
    if (promptsSignature !== campaignPromptsSignature) {
      campaignPromptsSignature = promptsSignature;
      promptBox.replaceChildren();
      if (!prompts.length) {
        promptPanel.hidden = true;
      } else {
        promptPanel.hidden = false;
        promptSummary.textContent = `查看下发给 ARTEX 的提示词（${prompts.length} 个任务）`;
        for (const prompt of prompts) promptBox.append(promptCard(prompt));
      }
    }
  }

  // 日志区：只取最近 40 行，按北京时间格式化后以换行连接
  const log = campaign.log || [];
  const logNode = $("campaignLog");
  const lines = log.slice(-40).map(beijingLog).join("\n") || "暂无日志";
  if (logNode.textContent !== lines) {
    // 更新前记录用户是否已接近底部（容差 10px），用于保持“跟随最新日志”的体验
    const atEnd = logNode.scrollTop + logNode.clientHeight >= logNode.scrollHeight - 10;
    logNode.textContent = lines;
    // 原本在底部或切换了实验时自动滚到底部；否则保留原滚动位置
    if (atEnd || logNode.dataset.id !== campaign.campaign_id) logNode.scrollTop = logNode.scrollHeight;
    logNode.dataset.id = campaign.campaign_id || "";
  }
}

/**
 * 清除探索图谱的节点选中态：重置 overviewSelectedNode、隐藏节点详情面板、清空详情内容，
 * 并将所有节点按钮的 aria-pressed 复位为 false。
 * @returns {void}
 * @sideeffect 修改多个 DOM 节点及 overviewSelectedNode 状态。
 */
function clearOverviewNode() {
  overviewSelectedNode = "";
  $("overviewNodeDetailPanel").hidden = true;
  $("overviewNodeDetail").replaceChildren();
  for (const button of $("overviewGraphNodes").querySelectorAll("[data-node]")) {
    button.setAttribute("aria-pressed", "false");
  }
}

/**
 * 切换/展示探索图谱中某节点的详情（点击已选中节点则取消选中，类似 toggle 行为）。
 * @param {object} node 被点击的图谱节点（含 id）。
 * @param {object} graph 当前完整图谱数据（供详情渲染展示邻接关系等）。
 * @returns {void}
 * @sideeffect 更新 overviewSelectedNode、节点 aria-pressed、详情面板内容，并平滑滚动详情面板到可视区域。
 */
function showOverviewNode(node, graph) {
  // 再次点击同一节点：取消选中
  if (overviewSelectedNode === node.id) {
    clearOverviewNode();
    return;
  }
  overviewSelectedNode = node.id;
  // 同步所有节点按钮的按下态（仅当前节点为 true）
  for (const button of $("overviewGraphNodes").querySelectorAll("[data-node]")) {
    button.setAttribute("aria-pressed", String(button.dataset.node === node.id));
  }
  $("overviewNodeDetailPanel").hidden = false;
  renderExplorationDetail(node, graph, $("overviewNodeDetail"), $("overviewNodeDetailTitle"));
  // 下一帧再滚动，确保详情内容已渲染且布局高度已确定；block:"nearest" 仅在不可见时滚动
  requestAnimationFrame(() => {
    $("overviewNodeDetailPanel").scrollIntoView({ block: "nearest", behavior: "smooth" });
  });
}

/**
 * 在探索图谱区域展示占位/提示信息并清空图谱画布与工具条。
 * 用于无任务、无节点、加载中、加载失败等状态。
 * @param {string} message 提示文案。
 * @param {{tag?: string}} [options] 右上角状态 tag 文案。
 * @returns {void}
 * @sideeffect 重置 overviewGraphDrawKey 与节点选中态，隐藏工具条和画布，清空图例/节点/边。
 */
function graphMessage(message, { tag = "" } = {}) {
  // 清空绘制签名，确保下次恢复绘制时不会因签名相同被误判跳过
  overviewGraphDrawKey = "";
  clearOverviewNode();
  $("overviewGraphTools").hidden = true;
  $("overviewGraphScroll").hidden = true;
  $("overviewGraphNodes").replaceChildren();
  $("overviewGraphEdges").replaceChildren();
  $("overviewGraphLegend").innerHTML = "";
  const tagNode = $("overviewGraphTag");
  tagNode.textContent = tag;
  tagNode.className = "tag";
  $("overviewGraphHint").textContent = message;
  // 以“正在”开头的提示视为加载态，附加 loading-message 动画样式
  $("overviewGraphHint").classList.toggle("loading-message", message.startsWith("正在"));
}

/**
 * 设置探索图谱缩放比例。
 *
 * 实现细节：图谱画布通过 CSS `zoom` 属性缩放（无需重算 SVG 坐标）。
 *  - 缩放值先四舍五入到 2 位小数，再夹紧到 [OVERVIEW_GRAPH_MIN_ZOOM, OVERVIEW_GRAPH_MAX_ZOOM]；
 *  - resetScroll=true 时把滚动容器回到左上角（用于“适应窗口”/初始化）；
 *  - 传入 anchor（鼠标指针的 client 坐标）时，以指针为锚点反算 scrollLeft/scrollTop，
 *    使指针下的图谱位置在缩放前后保持不动，实现“以鼠标为中心缩放”手感；
 *  - 若锚点为空或缩放值未变化则不改滚动位置。
 * @param {number|string} next 目标缩放比例（如 1 表示 100%）。
 * @param {{anchor?: {clientX: number, clientY: number}|null, resetScroll?: boolean}} [options] 缩放选项。
 * @returns {void}
 * @sideeffect 更新 overviewGraphZoom、画布 style.zoom、缩放标签文本及滚动容器位置。
 */
function setOverviewGraphZoom(next, { anchor = null, resetScroll = false } = {}) {
  const scroll = $("overviewGraphScroll");
  const canvas = $("overviewGraphCanvas");
  const numeric = Number(next);
  // 非有限数（NaN/Infinity）直接忽略，避免污染缩放状态
  if (!Number.isFinite(numeric)) return;
  const zoom = Math.min(OVERVIEW_GRAPH_MAX_ZOOM, Math.max(OVERVIEW_GRAPH_MIN_ZOOM, Math.round(numeric * 100) / 100));
  const previous = overviewGraphZoom;
  overviewGraphZoom = zoom;
  canvas.style.zoom = String(zoom);
  const label = $("overviewGraphZoomLabel");
  if (label) label.textContent = `${Math.round(zoom * 100)}%`;
  if (resetScroll) {
    scroll.scrollLeft = 0;
    scroll.scrollTop = 0;
    return;
  }
  // 以指针为锚点：先求指针在“未缩放内容坐标系”中的位置，再换算回新缩放下的滚动偏移
  if (anchor && previous > 0 && zoom !== previous) {
    const rect = scroll.getBoundingClientRect();
    const offsetX = anchor.clientX - rect.left;
    const offsetY = anchor.clientY - rect.top;
    scroll.scrollLeft = ((scroll.scrollLeft + offsetX) / previous) * zoom - offsetX;
    scroll.scrollTop = ((scroll.scrollTop + offsetY) / previous) * zoom - offsetY;
  }
}

/**
 * “适应窗口”缩放：按图谱内容尺寸与滚动容器可视尺寸（四周留 12px 边距，共 24px）
 * 计算最大可完整显示的比例，取宽高比例较小者，并重置滚动到左上角。
 * 边界条件：画布尺寸尚未测量（宽或高为 0）时直接返回，避免得到 0 或 Infinity 的异常缩放值；
 * 最终比例仍会由 setOverviewGraphZoom 夹紧到允许范围。
 * @returns {void}
 */
function fitOverviewGraph() {
  const scroll = $("overviewGraphScroll");
  if (!overviewGraphSize.width || !overviewGraphSize.height) return;
  const zoom = Math.min(
    (scroll.clientWidth - 24) / overviewGraphSize.width,
    (scroll.clientHeight - 24) / overviewGraphSize.height,
  );
  setOverviewGraphZoom(zoom, { resetScroll: true });
}

/**
 * 渲染探索链路图谱到总览页的紧凑画布中，并同步选中节点详情。
 *
 * 细节：
 *  - 无节点时展示空态提示；
 *  - 使用绘制签名（task_id + nodes + edges）跳过相同内容的重复绘制；
 *  - 绘制成功后记录逻辑尺寸（供适应窗口使用），按当前缩放比例重新应用 zoom（不重置滚动）；
 *  - 若之前选中的节点在新图中仍存在则刷新其详情，否则清除选中态。
 * @param {object} graph 图谱数据（task_id/nodes/edges）。
 * @param {object} campaign 当前实验对象（目前未直接使用，保留以匹配调用签名）。
 * @returns {void}
 */
function renderOverviewGraph(graph, campaign) {
  if (!graph?.nodes?.length) {
    graphMessage("该任务还没有探索节点；任务产生意图或事实后会出现在这里。", {
      tag: "暂无节点",
    });
    return;
  }
  // 绘制签名：内容未变化则跳过重绘，避免 4.5s 轮询造成节点闪烁/焦点丢失
  const drawKey = JSON.stringify([graph.task_id, graph.nodes, graph.edges]);
  if (drawKey === overviewGraphDrawKey) return;
  overviewGraphDrawKey = drawKey;
  $("overviewGraphScroll").hidden = false;
  $("overviewGraphTools").hidden = false;
  renderGraphLegend($("overviewGraphLegend"), { compact: true });
  // 调用通用图谱绘制器：紧凑布局、id 前缀避免与其它页面元素 id 冲突、
  // 传入当前选中节点、固定节点/列/行尺寸与内边距，并在激活节点（点击/键盘）时切换详情
  const size = drawExplorationGraph(graph, {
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
  overviewGraphSize = { width: size.width, height: size.height };
  // 以当前缩放值重新应用（新节点绘制后需要恢复用户之前的缩放状态）
  setOverviewGraphZoom(overviewGraphZoom);
  const edges = graph.edges || [];
  $("overviewGraphTag").textContent = `${graph.nodes.length} 节点 · ${edges.length} 关系`;
  const taskMeta = [
    graph.lab_id || "",
    graph.attack_type ? overviewAttackTypeName(graph.attack_type) : "",
  ].filter(Boolean).join(" · ");
  $("overviewGraphHint").textContent =
    `ARTEX 任务 #${graph.task_id}${taskMeta ? " · " + taskMeta : ""} · 拖动平移画布，滚轮缩放，节点详情在图下方显示`;
  $("overviewGraphHint").classList.remove("loading-message");
  // 重绘后恢复之前选中节点的详情（若节点仍存在）
  const selected = graph.nodes.find((node) => node.id === overviewSelectedNode);
  if (selected) {
    $("overviewNodeDetailPanel").hidden = false;
    renderExplorationDetail(selected, graph, $("overviewNodeDetail"), $("overviewNodeDetailTitle"));
  } else {
    clearOverviewNode();
  }
}

/**
 * 加载当前实验对应的 ARTEX 探索链路图谱（GET /api/campaigns/:id/graph）并渲染。
 *
 * 边界与缓存策略：
 *  - 无 campaign_id：显示引导文案；
 *  - 有 campaign 但无 task_id：区分“真实攻击等待任务建立”和“模拟回放无探索链路”；
 *  - 加载键 = [campaign_id, stage, finished_at, task_id]；相同键正在请求则跳过（防重入），
 *    已成功加载且非强制刷新也跳过（失败键相同也不重复请求，除非强制刷新）；
 *  - 内存 LRU 缓存（overviewGraphCache，最多 20 条）：命中时先立即渲染缓存；
 *    若缓存标记为 final（对应轮次已结束）且当前阶段非活跃且非强制刷新，则不再发请求；
 *  - 请求返回后会用最新 store 状态判断该轮次是否仍活跃，决定缓存 final 标记；
 *  - 请求失败时若有缓存则保留旧图并提示刷新失败，否则显示失败占位；
 *  - 通过 overviewGraphLoad 序号丢弃过期响应（例如切换轮次后旧请求才返回）。
 * @param {object} campaign 当前实验对象（可带 forceGraphRefresh:true 强制刷新）。
 * @returns {Promise<void>}
 */
async function loadOverviewGraph(campaign) {
  if (!campaign.campaign_id) {
    overviewGraph = null;
    overviewGraphKey = "";
    overviewGraphPendingKey = "";
    // 使在途请求失效
    overviewGraphLoad++;
    graphMessage("选择一轮真实攻击查看 ARTEX 探索链路。");
    return;
  }
  if (!campaign.task_id) {
    overviewGraph = null;
    overviewGraphKey = "";
    overviewGraphPendingKey = "";
    overviewGraphLoad++;
    const selectedTask = (campaign.tasks || []).find(t => t.task_id === campaign.selected_task_id);
    const active = ACTIVE_HISTORY_STAGES.has(campaign.stage);
    const pendingSelected = campaign.selected_task_id && selectedTask?.stage === "pending";
    const liveTaskPending = campaign.mode === "live" && active && (!campaign.selected_task_id || pendingSelected);
    graphMessage(pendingSelected
      ? "所选任务尚未启动，启动后会自动读取并刷新探索链路。"
      : liveTaskPending
        ? "ARTEX 任务建立后会自动读取并刷新探索链路。"
        : "所选任务没有可用的 ARTEX 探索链路。", {
      tag: liveTaskPending ? "等待任务" : "无任务",
    });
    return;
  }
  const key = JSON.stringify([
    campaign.campaign_id, campaign.stage, campaign.finished_at,
    campaign.task_id, campaign.selected_task_id || "",
  ]);
  const activeStage = ACTIVE_HISTORY_STAGES.has(campaign.stage);
  // 同一键的请求已在途中：直接返回，避免并发重复请求
  if (key === overviewGraphPendingKey) return;
  // 相同键已加载成功、或已失败过（且没有强制刷新）：跳过
  if (key === overviewGraphKey && (overviewGraph || overviewGraphErrorKey === key)
      && !campaign.forceGraphRefresh) return;
  const cacheKey = campaign.campaign_id + ":" + (campaign.selected_task_id || campaign.task_id || "");
  const cached = overviewGraphCache.get(cacheKey);
  if (cached) {
    // 先用缓存立即渲染出图，再按需后台刷新（stale-while-revalidate）
    overviewGraph = cached.graph;
    renderOverviewGraph(cached.graph, campaign);
    // 已结束轮次的最终图谱、非活跃阶段、且非强制刷新：缓存即最新，不发请求
    if (cached.final && !activeStage && !campaign.forceGraphRefresh) {
      overviewGraphKey = key;
      return;
    }
  }
  overviewGraphKey = key;
  overviewGraphPendingKey = key;
  const requestId = ++overviewGraphLoad;
  // 没有可用缓存、且当前显示的不是同一任务的图时，才切换到“加载中”占位，避免已有图闪烁消失
  if (!cached && (!overviewGraph || String(overviewGraph.task_id) !== String(campaign.task_id))) {
    overviewGraph = null;
    graphMessage("正在读取 ARTEX 探索链路…", { tag: "加载中" });
  }
  try {
    const taskQuery = campaign.selected_task_id
      ? "?task=" + encodeURIComponent(campaign.selected_task_id) : "";
    const result = await api(`/api/campaigns/${encodeURIComponent(campaign.campaign_id)}/graph${taskQuery}`);
    if (requestId !== overviewGraphLoad) return;
    overviewGraph = result;
    // 用最新 store 状态判断轮次是否仍在运行（发起请求后阶段可能已变化）
    const latest = findCampaign(getState(), campaign.campaign_id) || campaign;
    const latestActive = ACTIVE_HISTORY_STAGES.has(latest.stage);
    overviewGraphCache.set(cacheKey, { graph: result, final: !latestActive });
    // LRU 近似淘汰：Map 按插入顺序迭代，删除最早插入的 key 直到不超过 20 条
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
    // 仅当 pendingKey 仍属于本次请求时清除，避免误清后续新请求的标记
    if (overviewGraphPendingKey === key) overviewGraphPendingKey = "";
  }
}

/**
 * 为运行中的真实攻击轮次安排探索图谱轮询刷新（每 4.5 秒一次）。
 *
 * 规则：
 *  - 只有 stage === "running" 且存在 task_id 的轮次才轮询；其他情况清除定时器；
 *  - 同一 campaign 已排程时不重复排程；
 *  - 定时触发时若页面不可见（document.hidden 或总览页容器被隐藏），跳过本次刷新且不再续排；
 *  - 刷新时以 forceGraphRefresh:true 拉取最新图谱，完成后递归续排（使用最新状态）。
 * @param {object} campaign 当前实验对象。
 * @returns {void}
 */
function scheduleGraphRefresh(campaign) {
  const live = campaign?.stage === "running" && campaign.task_id;
  if (!live) {
    clearTimeout(overviewGraphTimer);
    overviewGraphTimer = null;
    overviewGraphTimerCampaign = "";
    return;
  }
  const timerKey = `${campaign.campaign_id}:${campaign.selected_task_id || ""}:${campaign.task_id}`;
  // 已有绑定同一轮次/任务的定时器：跳过
  if (overviewGraphTimer && overviewGraphTimerCampaign === timerKey) return;
  clearTimeout(overviewGraphTimer);
  overviewGraphTimerCampaign = timerKey;
  overviewGraphTimer = setTimeout(async () => {
    overviewGraphTimer = null;
    // 页面隐藏时暂停轮询（不续排；用户回到页面并重新渲染时会重新排程）
    if (document.hidden || document.querySelector('[data-page="overview"]')?.hidden) return;
    const current = findCampaign(getState(), campaign.campaign_id) || campaign;
    const ctx = overviewTaskContext(current);
    syncOverviewTaskSelectors(ctx.tasks, ctx.task);
    const derived = campaignWithSelectedTask(current, ctx);
    await loadOverviewGraph({ ...derived, forceGraphRefresh: true });
    scheduleGraphRefresh(derived);
  }, 4500);
}

/**
 * 生成 Token 用量明细表（按 worker 或按会话分组）。
 * @param {string} title 分组标题（如“按 worker”“按会话”）。
 * @param {Array<object>} rows 明细行，字段：name、input_tokens、output_tokens、cache_read_tokens。
 * @returns {HTMLElement} section.token-group 元素。
 */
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
    // 第 0 列为名称原文，其余数值列用 count 千分位格式化并加等宽字体类
    [row.name, row.input_tokens, row.output_tokens, row.cache_read_tokens]
      .forEach((value, index) => tr.append(el("td", index ? count(value) : value, index ? "mono" : "")));
    body.append(tr);
  }
  group.append(table);
  return group;
}

/**
 * 渲染 Token 用量区域：总指标（#overviewTokenStats）、说明状态文案（#overviewTokenStatus）、
 * 分组明细（#overviewTokenBreakdownPanel / #overviewTokenBreakdown）、以及“同步”按钮禁用态。
 *
 * 渲染缓存：将轮次 id/task_id/usage 对象/tokenMessage/连接状态/同步中状态拼成签名，
 * 相同则跳过整个 DOM 更新。
 * 无 usage 时的自动同步：若当前有 campaign_id、task_id、ARTEX 已连接、不在同步中，
 * 且该轮次尚未自动同步过（autoSyncedTokens 去重），则通过 setTimeout(…, 0) 异步触发一次
 * syncTokenUsage()，避免在渲染过程中同步修改状态/重入渲染；回调中会再次校验轮次未切换且仍连接。
 * @param {object} state 全局状态（读取 state.artex.connected）。
 * @returns {void}
 */
function renderTokenUsage(state) {
  const campaign = tokenOverview;
  const usage = campaign?.token_usage;
  const connected = Boolean(state?.artex?.connected);
  const taskId = campaign?.task_id;
  const renderSignature = JSON.stringify([
    campaign?.campaign_id || "", campaign?.internal_task_id || "", taskId || "",
    usage || null, tokenMessage, connected, syncingTokens,
  ]);
  if (renderSignature === tokenRenderSignature) return;
  tokenRenderSignature = renderSignature;
  // 同步按钮仅在已连接、有关联任务、且不在同步中时可用
  $("syncTokenUsage").disabled = syncingTokens || !taskId || !connected;
  $("overviewTokenStats").hidden = !usage;
  // 状态文案优先级：显式消息 > 已记录用量 > 按缺失条件给出引导提示
  text("overviewTokenStatus", tokenMessage || (usage
    ? `ARTEX 任务累计 · 记录于 ${beijingTime(usage.recorded_at)}（北京时间）`
    : !campaign?.campaign_id ? "选择实验后查看 Token 用量。"
      : !taskId ? "该实验没有关联 ARTEX 任务。"
        : !connected ? "尚无用量记录；连接 ARTEX 后可同步。"
          : "正在读取该任务的 Token 用量…"));
  // 正在读取（无 usage 且条件齐备）时显示加载动画
  $("overviewTokenStatus").classList.toggle("loading-message", !usage && Boolean(campaign?.campaign_id && taskId && connected));
  const breakdownPanel = $("overviewTokenBreakdownPanel");
  const breakdown = $("overviewTokenBreakdown");
  if (!usage) {
    $("overviewTokenStats").replaceChildren();
    breakdownPanel.hidden = true;
    breakdown.replaceChildren();
    const syncKey = (campaign?.campaign_id || "") + ":" + (campaign?.task_id || "");
    if (campaign?.campaign_id && taskId && connected && !syncingTokens
        && !autoSyncedTokens.has(syncKey)) {
      autoSyncedTokens.add(syncKey);
      // 异步下一宏任务执行，确保当前渲染完成且状态稳定后再同步
      window.setTimeout(() => {
        if (tokenOverview?.campaign_id === campaign.campaign_id
            && (tokenOverview?.task_id || "") === (campaign.task_id || "")
            && getState()?.artex?.connected) syncTokenUsage();
      }, 0);
    }
    return;
  }
  // 顶部汇总指标：输入、输出、输入+输出、缓存读取、缓存写入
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
  // 分组明细：仅有数据时才加入对应分组，全空则隐藏明细面板
  const groups = [];
  if (usage.workers?.length) groups.push(["按 worker", usage.workers]);
  if (usage.sessions?.length) groups.push(["按会话", usage.sessions]);
  breakdownPanel.hidden = groups.length === 0;
  breakdown.replaceChildren(...groups.map(([title, rows]) => tokenRowsTable(title, rows)));
}

/**
 * 加载当前实验的概览数据以获取 Token 用量（GET /api/campaigns/:id/overview）。
 *
 * 去重键 = [campaign_id, task_id, stage, finished_at]；键未变时不重复请求，仅重新渲染。
 * 请求期间先置入占位 campaign 对象（token_usage:null）并显示读取中消息；
 * 返回后通过序号 tokenLoad 与当前选择轮次（archiveChoice）双重校验，丢弃过期响应；
 * 并校验返回体 campaign_id 与请求一致，防止串轮。
 * @param {object} campaign 当前实验对象。
 * @param {object} state 全局状态。
 * @returns {Promise<void>}
 */
async function loadTokenUsage(campaign, state) {
  if (!campaign.campaign_id) {
    tokenLoad++;
    tokenKey = "";
    tokenOverview = null;
    tokenMessage = "";
    renderTokenUsage(state);
    return;
  }
  const selectedTaskId = campaign.selected_task_id || "";
  const key = JSON.stringify([
    campaign.campaign_id, selectedTaskId, campaign.task_id, campaign.stage, campaign.finished_at,
  ]);
  if (key === tokenKey) {
    renderTokenUsage(state);
    return;
  }
  tokenKey = key;
  const request = ++tokenLoad;
  if (selectedTaskId && !campaign.task_id) {
    tokenOverview = { campaign_id: campaign.campaign_id, task_id: "", token_usage: null };
    tokenMessage = "所选任务尚未启动，暂无 Token 用量。";
    renderTokenUsage(state);
    return;
  }
  // 先渲染占位态，避免展示上一轮次的用量数据
  tokenOverview = {
    campaign_id: campaign.campaign_id, task_id: campaign.task_id,
    internal_task_id: selectedTaskId, token_usage: null,
  };
  tokenMessage = "正在读取该任务的 Token 用量…";
  renderTokenUsage(state);
  try {
    const taskQuery = selectedTaskId ? "?task=" + encodeURIComponent(selectedTaskId) : "";
    const data = await api(`/api/campaigns/${encodeURIComponent(campaign.campaign_id)}/overview${taskQuery}`);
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

/**
 * 手动/自动同步 ARTEX 任务 Token 用量（POST /api/campaigns/:id/token-usage）。
 *
 * 防重入：syncingTokens 为 true 时直接返回；使用 buttonBusy 让按钮显示“同步中…”并禁用，
 * 结束后调用返回的 restoreButton 恢复按钮原始内容。
 * 结果仅在同步完成时 tokenOverview 仍属于同一 campaign_id 时才应用，避免轮次切换后串数据。
 * @returns {Promise<void>}
 */
async function syncTokenUsage() {
  const campaignId = tokenOverview?.campaign_id;
  const selectedTaskId = tokenOverview?.internal_task_id || "";
  if (!campaignId || syncingTokens) return;
  syncingTokens = true;
  const restoreButton = buttonBusy($("syncTokenUsage"), "同步中…");
  tokenMessage = "正在同步 ARTEX 用量…";
  renderTokenUsage(stateData());
  try {
    const taskQuery = selectedTaskId ? "?task=" + encodeURIComponent(selectedTaskId) : "";
    const usage = await api(`/api/campaigns/${encodeURIComponent(campaignId)}/token-usage${taskQuery}`, { method: "POST" });
    if (tokenOverview?.campaign_id === campaignId
        && (tokenOverview?.internal_task_id || "") === selectedTaskId) {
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

/**
 * 生成历史实验数据源签名：取 store 中每个 campaign 的 id/stage/review_revision/finished_at。
 * 该签名变化意味着活动实验列表有变化，需要重新拉取历史分页。
 * @param {object} state 全局状态。
 * @returns {string} JSON 签名字符串。
 */
function historySourceKey(state) {
  // 只把结构性字段纳入签名；运行中的请求计数通过 campaign-live 合并进数据，
  // 不应触发历史分页重新请求造成表格闪烁。
  return JSON.stringify((state.campaigns || []).map(c => [c.campaign_id, c.stage,
    c.review_revision, c.finished_at]));
}

/**
 * 渲染历史实验表格、分页信息与翻页按钮。
 *
 * 细节：
 *  - 先钳制 historyPage 不超过最大页数，防止数据变少后停留在越界页；
 *  - 渲染签名包含当前选中轮次、分页参数、加载/错误状态及每行展示字段，未变则跳过；
 *  - 四种表格状态：加载中占位行、错误行（带 data-history-retry 重试按钮）、空状态、数据行；
 *  - 数据行中实验 id 为可点击按钮（data-overview-campaign），aria-pressed 标记当前选中；
 *  - review_revision 字段映射归档状态：missing/空 -> 未归档，unavailable -> 不可读，其他 -> 已写入。
 * @returns {void}
 */
function historyRowKey(c) {
  return JSON.stringify([c.campaign_id, c.stage, c.origin || "", c.origin_label || "",
    c.records_captured, c.payload_requests,
    c.review_revision, c.started_at, c.finished_at, c.mode, campaignLabLabel(c),
    campaignAttackType(c), attackTypeLabel(c),
    ((c.config || {}).llm || {}).model || "",
    ((c.config || {}).gateway || {}).detector || "",
    ((c.config || {}).gateway || {}).model_name || "",
    ((c.config || {}).gateway || {}).mode || "",
    ((c.config || {}).gateway || {}).threshold,
    ((c.config || {}).gateway || {}).url || "",
    c.detection_summary?.detected, c.detection_summary?.undetected,
    c.detection_summary?.detection_error,
    deletingCampaigns.has(c.campaign_id),
    c.campaign_id === overviewCampaignId,
    expandedHistoryAttacks.has(c.campaign_id)]);
}

/**
 * 只更新历史表格中“耗时”列文本（运行中实验按当前时间刷新），不重建表格行，
 * 避免每秒重绘整个表格造成页面看起来一直在刷新。
 * @param {number} [now=Date.now()] 当前毫秒时间戳。
 * @returns {void}
 */
function updateHistoryElapsed(now = Date.now()) {
  const nowIso = new Date(now).toISOString();
  for (const cell of document.querySelectorAll("#historyBody td[data-elapsed-start]")) {
    const start = cell.dataset.elapsedStart || "";
    const end = cell.dataset.elapsedEnd || nowIso;
    const label = durationText(start, end) || "—";
    if (cell.textContent !== label) cell.textContent = label;
  }
}

/**
 * 构造单条历史实验行 DOM。
 * @param {object} c 历史实验记录。
 * @param {number} now 当前毫秒时间戳（用于运行中实验的耗时计算）。
 * @returns {HTMLTableRowElement} 表格行。
 */
function historyRowElement(c, now) {
  const tr = el("tr");
  const config = c.config || {};
  const llm = config.llm || {};
  const gateway = config.gateway || {};
  const title = el("td", null, "mono");
  const isSelected = c.campaign_id === overviewCampaignId;
  tr.classList.toggle("selected", isSelected);
  const button = el("button", c.campaign_id, "table-link");
  button.type = "button";
  button.dataset.overviewCampaign = c.campaign_id;
  button.setAttribute("aria-pressed", String(isSelected));
  button.title = isSelected ? "当前选中的实验" : "点击切换查看该实验";
  title.append(button);
  // 实验类型列：显著标识临时远程靶场实验 / 远程靶场实验 / 本地靶场实验。
  const origin = campaignOrigin(c);
  const originCell = el("td", null, "history-origin");
  if (origin.label) {
    const originTag = el("span", origin.label, "tag origin-tag" + (origin.tone ? " origin-" + origin.tone : ""));
    originTag.title = origin.code === "remote_prompt"
      ? "临时远程靶场实验：经 8086 检测网关中继访问远程靶场"
      : origin.code === "vulfocus"
        ? "远程靶场实验：平台管理的 Vulfocus 靶场"
        : "本地靶场实验";
    originCell.append(originTag);
  } else {
    originCell.textContent = "—";
  }
  // 靶场列：友好名称 + 安全等级 / 远程组件名；title 保留原始 lab_id 与难度便于排查。
  const lab = campaignLabLabel(c);
  const labCell = el("td", lab, "history-lab");
  const labIdText = config.lab_id || c.lab_id || lab;
  const levelText = campaignLabIdentity(c).level;
  labCell.title = levelText ? `${labIdText} · 难度 ${levelText}` : labIdText;
  // 攻击类型列：展示类型中文名；超过阈值时折叠为前 N 项 + “+N”按钮，可点击展开全部。
  const attackTypeIdsValue = attackTypeIds(c);
  const attackLabels = attackTypeLabels(c);
  const attackExpanded = expandedHistoryAttacks.has(c.campaign_id);
  const visibleAttacks = attackExpanded ? attackLabels : attackLabels.slice(0, HISTORY_ATTACK_VISIBLE);
  const attackCell = el("td", null, "history-attack-type");
  const attackWrap = el("div", null, "attack-type-cell" + (attackExpanded ? " expanded" : ""));
  attackWrap.append(el("span", visibleAttacks.join("、"), "attack-type-names"));
  if (attackLabels.length > HISTORY_ATTACK_VISIBLE) {
    const hiddenCount = attackLabels.length - HISTORY_ATTACK_VISIBLE;
    const toggle = el("button", attackExpanded ? "收起" : `+${hiddenCount}`, "attack-type-toggle");
    toggle.type = "button";
    toggle.dataset.toggleAttackTypes = c.campaign_id;
    toggle.setAttribute("aria-expanded", String(attackExpanded));
    toggle.title = attackExpanded ? "收起攻击类型" : `展开全部 ${attackLabels.length} 个攻击类型`;
    attackWrap.append(toggle);
  }
  attackCell.append(attackWrap);
  if (attackTypeIdsValue.length) attackCell.title = attackTypeIdsValue.join(", ");
  // 检测网关列：展示启动时快照的检测器、模式与阈值；完整 URL/模型信息放在悬浮提示中。
  const detectorName = detectorLabel(gateway);
  const gatewayMode = gateway.mode || "";
  const gatewayThreshold = Number.isFinite(gateway.threshold)
    ? Number(gateway.threshold).toFixed(2) : "";
  const gatewayText = detectorName
    ? [detectorName, gatewayMode, gatewayThreshold].filter(Boolean).join(" · ")
    : "—";
  const gatewayCell = el("td", gatewayText, "history-gateway");
  if (detectorName || gateway.url) {
    gatewayCell.title = [
      detectorName ? "检测器：" + detectorName : "",
      gateway.model_id ? "模型配置：" + gateway.model_id : "",
      gatewayMode ? "模式：" + gatewayMode : "",
      gatewayThreshold ? "阈值：" + gatewayThreshold : "",
      gateway.url ? "网关：" + gateway.url : "",
    ].filter(Boolean).join(" · ");
  }
  const [stage, tone] = stageInfo(c.stage || "idle");
  const cell = el("td");
  cell.append(el("span", stage, "tag " + tone));
  if (c.error) cell.title = c.error;
  // review_revision 表示归档审核版本：缺失/空/missing 视为未归档，unavailable 表示不可读
  const file = !c.review_revision || c.review_revision === "missing" ? "未归档"
    : c.review_revision === "unavailable" ? "不可读" : "已写入";
  // 已检出：展示检测器对该轮请求的检出数量与未检出/检测异常统计。
  const detection = c.detection_summary || {};
  const detected = Number.isFinite(detection.detected) ? detection.detected : undefined;
  const successCell = el("td", count(detected), "mono" + (Number.isFinite(detected) && detected > 0 ? " result-success" : ""));
  const evalTitle = [];
  if (Number.isFinite(detected)) evalTitle.push(`已检出 ${count(detected)} 条`);
  if (Number.isFinite(detection.undetected)) evalTitle.push(`未检出 ${count(detection.undetected)} 条`);
  if (Number.isFinite(detection.detection_error)) evalTitle.push(`检测异常 ${count(detection.detection_error)} 条`);
  const typeCount = Object.keys(detection.by_attack_type || {}).length;
  if (typeCount) evalTitle.push(`覆盖 ${typeCount} 个攻击类型`);
  if (evalTitle.length) successCell.title = evalTitle.join("；") + "。";
  const llmCell = el("td", llm.model || "—", "history-llm");
  if (llm.model) {
    llmCell.title = [llm.provider, llm.model, llm.base_url].filter(Boolean).join(" · ");
  }
  // 运行中的实验尚未写入 finished_at：耗时单元格带上开始时间标记，由 updateHistoryElapsed 原地刷新。
  const activeRow = ACTIVE_HISTORY_STAGES.has(c.stage) && !c.finished_at;
  const elapsedEnd = c.finished_at || (activeRow ? new Date(now).toISOString() : "");
  const requestCell = el("td", `${count(c.records_captured)} / ${count(c.payload_requests)}`, "mono");
  requestCell.title = `请求 ${count(c.records_captured)} 条；未检出 ${count(c.payload_requests)} 条`;
  const elapsedCell = el("td", durationText(c.started_at, elapsedEnd) || "—");
  if (activeRow) {
    elapsedCell.dataset.elapsedStart = c.started_at || "";
    elapsedCell.dataset.elapsedEnd = "";
  }
  const deleting = deletingCampaigns.has(c.campaign_id);
  const actionCell = el("td", null, "history-actions");
  const deleteButton = el("button", deleting ? "删除中…" : "删除", "danger history-delete");
  deleteButton.type = "button";
  deleteButton.dataset.deleteCampaign = c.campaign_id;
  deleteButton.disabled = deleting;
  deleteButton.title = "删除该历史实验及其请求记录与缓存";
  actionCell.append(deleteButton);
  tr.dataset.historyRow = c.campaign_id;
  tr.dataset.historyRowKey = historyRowKey(c);
  tr.append(title, originCell, labCell, attackCell, el("td", c.mode === "live" ? "真实" : "模拟"), gatewayCell, cell,
    requestCell, successCell, llmCell, el("td", file),
    el("td", beijingTime(c.started_at) || "—"), elapsedCell, actionCell);
  return tr;
}

/**
 * 渲染历史实验表格、分页信息与翻页按钮。
 *
 * 细节：
 *  - 先钳制 historyPage 不超过最大页数，防止数据变少后停留在越界页；
 *  - 渲染签名包含当前选中轮次、分页参数、加载/错误状态及每行展示字段，未变则只原地刷新耗时；
 *  - 数据变化时按行增量更新：未变化的行保留原 DOM，避免轮询时整表重建闪烁；
 *  - 四种表格状态：加载中占位行、错误行（带 data-history-retry 重试按钮）、空状态、数据行；
 *  - 数据行中实验 id 为可点击按钮（data-overview-campaign），aria-pressed 标记当前选中；
 *  - review_revision 字段映射归档状态：missing/空 -> 未归档，unavailable -> 不可读，其他 -> 已写入。
 * @returns {void}
 */
function renderHistory() {
  const pageCount = Math.max(1, Math.ceil(historyTotal / historyPageSize));
  historyPage = Math.min(historyPage, pageCount - 1);
  const start = historyPage * historyPageSize;
  const now = Date.now();
  // 签名不包含当前秒数：耗时列由 updateHistoryElapsed 原地更新，避免每秒重建整张表。
  const key = JSON.stringify([overviewCampaignId, historyPage, historyPageSize, historyTotal,
    historyLoading, historyError, [...deletingCampaigns].sort(),
    historyRows.map(c => historyRowKey(c))]);
  if (key === historyKey) {
    updateHistoryElapsed(now);
    return;
  }
  historyKey = key;
  // 计数文案：有数据时显示 “起–止 / 总数 条”，加载中显示读取中，否则 0 条
  text("historyCount", historyTotal
    ? `${count(start + 1)}–${count(Math.min(start + historyPageSize, historyTotal))} / ${count(historyTotal)} 条`
    : historyLoading ? "正在读取…" : "0 条实验");
  $("historyCount").classList.toggle("loading-message", historyLoading);
  text("historyPageLabel", historyTotal ? `${historyPage + 1} / ${pageCount}` : "0 / 0");
  $("historyPageSize").value = String(historyPageSize);
  // 翻页按钮禁用逻辑：加载中、无数据、或已在首/末页时禁用对应按钮
  $("historyPager").querySelector('[data-history-page="first"]').disabled = historyPage === 0 || !historyTotal || historyLoading;
  $("historyPager").querySelector('[data-history-page="previous"]').disabled = historyPage === 0 || !historyTotal || historyLoading;
  $("historyPager").querySelector('[data-history-page="next"]').disabled = historyPage >= pageCount - 1 || !historyTotal || historyLoading;
  $("historyPager").querySelector('[data-history-page="last"]').disabled = historyPage >= pageCount - 1 || !historyTotal || historyLoading;
  const body = $("historyBody");
  if (historyLoading) {
    body.innerHTML = '<tr><td colspan="14" class="empty loading-row">正在读取历史实验…</td></tr>';
    return;
  }
  if (historyError) {
    // 错误状态：显示错误信息 + 重试按钮（由 #historyBody 的委托点击处理）
    body.replaceChildren();
    const row = el("tr");
    const cell = el("td", null, "empty");
    cell.colSpan = 12;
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
    body.innerHTML = '<tr><td colspan="14" class="empty">暂无记录</td></tr>';
    return;
  }
  // 增量更新：未变化的行保留原 DOM，仅替换数据发生变化的行。
  const existing = new Map();
  for (const tr of body.querySelectorAll("tr[data-history-row]")) {
    existing.set(tr.dataset.historyRow, tr);
  }
  const desired = historyRows.map(c => {
    const old = existing.get(c.campaign_id);
    existing.delete(c.campaign_id);
    if (old && old.dataset.historyRowKey === historyRowKey(c)) return old;
    return historyRowElement(c, now);
  });
  const currentRows = [...body.querySelectorAll("tr[data-history-row]")];
  if (currentRows.length !== desired.length) {
    body.replaceChildren(...desired);
  } else {
    for (let index = 0; index < desired.length; index += 1) {
      if (currentRows[index] !== desired[index]) body.replaceChild(desired[index], currentRows[index]);
    }
  }
  updateHistoryElapsed(now);
}

/**
 * 加载历史实验分页（GET /api/campaign-history?offset=&limit=）。
 *
 * 去重：加载键 = [页码, 每页条数, 活动实验数据源签名]；非强制且键相同则只重新渲染缓存行。
 * 竞态：自增 historyRequest 序号，返回时序号不一致则丢弃。
 * 越界处理：若后端返回的总页数小于当前页（例如数据被清理导致页数减少），
 * 自动回退到最后一页并强制重新加载。
 * 历史选中兜底：若当前选中的轮次出现在本页历史记录中但不在 store 活动列表中，
 * 将其保存到 historicalSelection，供 selectedCampaign 展示，并触发 render 刷新相关信息。
 * @param {object} [state=stateData()] 全局状态。
 * @param {boolean} [force=false] 是否忽略去重键强制请求。
 * @returns {Promise<void>}
 */
async function loadHistoryPage(state = stateData(), force = false) {
  const source = historySourceKey(state);
  const key = JSON.stringify([historyPage, historyPageSize, source]);
  if (!force && key === historyLoadKey) {
    renderHistory();
    return;
  }
  historyLoadKey = key;
  // 同一页已有数据时做静默刷新：保留当前表格行与滚动位置，请求返回后再原地更新，
  // 避免每次状态变化都把表格清空并闪出“正在读取历史实验…”。
  const silent = historyRows.length > 0 && historyLoadedPage === historyPage;
  const request = ++historyRequest;
  if (!silent) {
    historyLoading = true;
    historyError = "";
    historyRows = [];
    historyKey = "";
    renderHistory();
  }
  try {
    const params = new URLSearchParams({ offset: historyPage * historyPageSize, limit: historyPageSize });
    const page = await api("/api/campaign-history?" + params);
    if (request !== historyRequest) return;
    historyTotal = page.total;
    const pageCount = Math.max(1, Math.ceil(historyTotal / historyPageSize));
    if (historyPage >= pageCount) {
      // 当前页越界：回退到最后一页并递归强制加载
      historyPage = pageCount - 1;
      historyLoadKey = "";
      historyLoadedPage = -1;
      historyLoading = false;
      historyKey = "";
      return loadHistoryPage(state, true);
    }
    historyError = "";
    historyRows = page.items || [];
    historyLoadedPage = historyPage;
    const selectedRecord = historyRows.find(item => item.campaign_id === overviewCampaignId);
    if (selectedRecord && !findCampaign(stateData(), overviewCampaignId)) historicalSelection = selectedRecord;
    historyLoading = false;
    renderHistory();
    if (selectedRecord) render(stateData());
  } catch (cause) {
    if (request !== historyRequest) return;
    if (silent) return;
    historyLoading = false;
    historyError = cause.message;
    historyTotal = 0;
    historyKey = "";
    renderHistory();
  }
}

// 临时远程测试路由：/remote 复用同一前端，新建实验弹窗改为把远程直连提示词提交给 ARTEX。
const REMOTE_ROUTE = /^\/remote\/?$/.test(window.location.pathname || "");
let flagDialogMatrixSignature = "";
let flagDialogActionsBound = false;
// 远程提示词默认值（GET /api/remote/prompt）及加载状态。
let remotePromptDefault = "";
let remotePromptLoading = false;
let remotePromptError = "";
// 新建实验弹窗的“将下发提示词”预览：签名去重 + 请求序号防止旧响应覆盖新选择。
let flagPromptPreviewSignature = "";
let flagPromptPreviewRequest = 0;
let flagPromptPreviewData = [];

function flagDialogTargets() {
  const targets = [];
  for (const row of document.querySelectorAll("#labMatrix .target-matrix-row")) {
    const labCheck = row.querySelector("input[data-lab]");
    if (!labCheck || !labCheck.checked) continue;
    const types = [...row.querySelectorAll("input[data-lab-type]")]
      .filter((item) => item.checked)
      .map((item) => item.dataset.labType);
    if (types.length) targets.push({ lab_id: labCheck.dataset.lab, attack_types: types });
  }
  return targets;
}

function syncRemoteDialogChrome() {
  if (!REMOTE_ROUTE) return;
  const title = $("campaignDialogTitle");
  if (title) title.textContent = "新建远程靶场实验";
  const subtitle = $("campaignDialogSubtitle");
  if (subtitle) {
    subtitle.textContent = "ARTEX 按提示词自行经 8086 管理接口中继以直连模式启停靶场，攻击请求经 8086 检测网关记录为已检出/未检出。";
  }
  const banner = $("remoteRouteBanner");
  if (banner) banner.hidden = false;
  const panel = $("remoteModePanel");
  if (panel) panel.hidden = false;
  for (const nodeId of ["flagMatrixHead", "labMatrix"]) {
    const node = $(nodeId);
    if (node) node.hidden = true;
  }
  const parallel = $("expParallel");
  if (parallel) {
    parallel.value = "1";
    parallel.disabled = true;
    parallel.title = "远程临时测试只创建一个 ARTEX 任务";
  }
}

function updateRemotePromptStatus() {
  if (!REMOTE_ROUTE) return;
  const node = $("remoteModeStatus");
  if (!node) return;
  node.textContent = remotePromptLoading ? "正在读取默认提示词…"
    : remotePromptError ? "读取默认提示词失败：" + remotePromptError
      : "ARTEX 经 8086 管理接口中继以直连模式启停环境，攻击请求统一发往 8086 检测网关。";
}

async function loadRemotePrompt(force = false) {
  if (!REMOTE_ROUTE) return;
  const textarea = $("remotePrompt");
  if (remotePromptDefault && !force) {
    if (textarea && !textarea.value.trim()) textarea.value = remotePromptDefault;
    updateRemotePromptStatus();
    updateFlagDialogValidity();
    return;
  }
  if (remotePromptLoading) return;
  remotePromptLoading = true;
  remotePromptError = "";
  updateRemotePromptStatus();
  updateFlagDialogValidity();
  try {
    const data = await api("/api/remote/prompt");
    remotePromptDefault = data.prompt || "";
    if (textarea) textarea.value = remotePromptDefault;
  } catch (cause) {
    remotePromptError = cause.message || "读取默认提示词失败";
  }
  remotePromptLoading = false;
  updateRemotePromptStatus();
  updateFlagDialogValidity();
}

function isRemoteLabId(labId) {
  return String(labId || "") === "remote" || String(labId || "").startsWith("vulfocus:");
}

/**
 * 返回当前运行中的实验 ID 列表；兼容旧接口只返回单个当前实验的形态。
 * @param {object} state 全局状态。
 * @returns {string[]} 运行中实验 ID 列表。
 */
function runningCampaignIds(state) {
  if (Array.isArray(state?.running_ids)) return state.running_ids.filter(Boolean);
  const current = state?.running && state?.campaign?.campaign_id ? state.campaign.campaign_id : "";
  return current ? [current] : [];
}

/**
 * 返回运行中实验的元数据（来源、占用靶场、是否占用远程网关），用于并发占用判断与提示。
 * @param {object} state 全局状态。
 * @returns {Array<{campaign_id: string, origin: string, origin_label: string, labs: string[], remote: boolean}>} 元数据列表。
 */
function runningExperimentMetaList(state) {
  if (Array.isArray(state?.running_experiments)) return state.running_experiments;
  return runningCampaignIds(state).map((id) => {
    const campaign = findCampaign(state, id) || {};
    const config = campaign.config || {};
    const labs = (config.targets || []).map((target) => String(target?.lab_id || "")).filter(Boolean);
    if (!labs.length && config.lab_id) labs.push(String(config.lab_id));
    const remote = labs.some(isRemoteLabId) || campaign.origin === "remote_prompt" || campaign.origin === "vulfocus";
    return {
      campaign_id: id,
      origin: campaign.origin || "",
      origin_label: campaign.origin_label || "",
      labs,
      remote,
    };
  });
}

/** /remote 页面与本地靶场页面的靶场入口切换与入口标题。 */
function syncLabModeSwitch() {
  const local = $("labModeLocal");
  const remote = $("labModeRemote");
  if (local) {
    if (REMOTE_ROUTE) local.removeAttribute("aria-current");
    else local.setAttribute("aria-current", "page");
    local.title = "本地靶场实验入口";
  }
  if (remote) {
    if (REMOTE_ROUTE) remote.setAttribute("aria-current", "page");
    else remote.removeAttribute("aria-current");
    remote.title = "临时远程靶场实验入口";
  }
  const heading = $("overviewHeading");
  if (heading) heading.textContent = REMOTE_ROUTE ? "远程靶场测试" : "实验总览";
}

/**
 * 在靶场入口切换标签上显示各类运行中实验数量，便于发现同时运行的本地/远程实验。
 * @param {object} state 全局状态。
 * @returns {void}
 */
function renderLabModeCounts(state) {
  const running = runningExperimentMetaList(state);
  const localCount = running.filter((item) => !item.remote).length;
  const remoteCount = running.filter((item) => item.remote).length;
  for (const [id, value] of [["labModeLocalCount", localCount], ["labModeRemoteCount", remoteCount]]) {
    const node = $(id);
    if (!node) continue;
    node.hidden = value <= 0;
    node.textContent = value > 0 ? `运行中 ${value}` : "";
  }
}

/**
 * 更新所选实验的停止按钮与并发运行提示（支持多个实验同时运行，分别停止）。
 * @param {object} state 全局状态。
 * @param {object} campaign 当前选中的实验。
 * @returns {void}
 */
function renderRunControls(state, campaign) {
  const runningIds = runningCampaignIds(state);
  const selectedId = campaign?.campaign_id || "";
  const selectedRunning = Boolean(selectedId && runningIds.includes(selectedId));
  const stop = $("runStop");
  if (stop) {
    stop.hidden = !selectedRunning;
    stop.disabled = !selectedRunning || stoppingCampaign;
    stop.title = selectedRunning ? "停止当前选中的实验（不影响其他运行中的实验）" : "";
  }
  const others = runningIds.filter((id) => id !== selectedId);
  const notice = $("overviewRunNotice");
  if (!notice) return;
  if (!others.length) {
    notice.hidden = true;
    notice.textContent = "";
    return;
  }
  const metaById = new Map(runningExperimentMetaList(state).map((item) => [item.campaign_id, item]));
  const labels = others.map((id) => {
    const meta = metaById.get(id);
    const label = meta?.origin_label || "";
    return label ? `${id}（${label}）` : id;
  });
  notice.hidden = false;
  notice.textContent = `${selectedRunning ? "同时还有" : "当前有"} ${labels.length} 个实验正在运行：${labels.join("、")}；可在“实验轮次”中切换查看并分别停止。`;
}

function updateFlagDialogValidity(state = stateData()) {
  const button = $("runStart");
  const hint = $("flagMatrixHint");
  if (!button || !hint) return;
  const connected = Boolean((state?.artex || {}).connected);
  const runningMetas = runningExperimentMetaList(state);
  if (REMOTE_ROUTE) {
    const prompt = ($("remotePrompt")?.value || "").trim();
    const busyRemote = runningMetas.some((item) => item.remote);
    hint.textContent = remotePromptError ? "读取默认提示词失败：" + remotePromptError
      : remotePromptLoading && !prompt ? "正在读取默认提示词…"
        : !prompt ? "请填写提交给 ARTEX 的提示词。"
          : busyRemote ? "已有远程靶场实验正在运行，请先停止后再启动新的远程实验（本地靶场实验可同时运行）。"
            : "将按提示词创建 1 个 ARTEX 任务；请求经 8086 检测网关记录为已检出/未检出。";
    hint.classList.toggle("is-ready", Boolean(prompt) && !busyRemote);
    button.disabled = startingCampaign || busyRemote || !connected || !prompt || remotePromptLoading;
    button.title = !prompt ? "请填写提示词"
      : busyRemote ? "已有远程靶场实验正在运行" : !connected ? "ARTEX 尚未连接" : "";
    const openButton = $("openCampaign");
    if (openButton) openButton.disabled = startingCampaign || !connected;
    return;
  }
  const targets = flagDialogTargets();
  const taskCount = targets.reduce((sum, item) => sum + item.attack_types.length, 0);
  // 并发占用检查：目标靶场（本地靶场或远程网关）正被其他运行中实验占用时禁止启动。
  const busyLabs = new Map();
  for (const item of runningMetas) {
    for (const lab of item.labs || []) {
      if (!busyLabs.has(lab)) busyLabs.set(lab, item.origin_label || item.campaign_id);
    }
  }
  const busyRemote = runningMetas.some((item) => item.remote);
  const conflicts = [];
  for (const target of targets) {
    const labId = target.lab_id;
    if (isRemoteLabId(labId)) {
      if (busyRemote) conflicts.push(labId);
    } else if (busyLabs.has(labId)) {
      conflicts.push(labId);
    }
  }
  const conflictLabels = [...new Set(conflicts)];
  if (conflictLabels.length) {
    hint.textContent = `靶场 ${conflictLabels.join("、")} 正被运行中的实验占用，请等待其结束或更换靶场。`;
    hint.classList.remove("is-ready");
  } else if (targets.length) {
    hint.textContent = `已选择 ${targets.length} 个靶场，将创建 ${taskCount} 个攻击任务。`;
    hint.classList.add("is-ready");
  } else {
    hint.textContent = "尚未选择靶场与攻击类型。";
    hint.classList.remove("is-ready");
  }
  loadFlagPromptPreview(targets);
  button.disabled = startingCampaign || !connected || !targets.length || conflictLabels.length > 0;
  button.title = conflictLabels.length ? "所选靶场正被运行中的实验占用"
    : !targets.length ? "请至少选择一个靶场和攻击类型" : !connected ? "ARTEX 尚未连接" : "";
  const openButton = $("openCampaign");
  if (openButton) openButton.disabled = startingCampaign || !connected;
}

function bindFlagDialogActions() {
  if (flagDialogActionsBound) return;
  flagDialogActionsBound = true;
  $("matrixSelectAll")?.addEventListener("click", () => {
    for (const row of document.querySelectorAll("#labMatrix .target-matrix-row")) {
      if (row.hidden) continue;
      const labCheck = row.querySelector("input[data-lab]");
      if (!labCheck) continue;
      labCheck.checked = true;
      for (const typeCheck of row.querySelectorAll("input[data-lab-type]")) {
        typeCheck.disabled = false;
        typeCheck.checked = true;
      }
    }
    updateFlagDialogValidity();
  });
  $("matrixClear")?.addEventListener("click", () => {
    for (const row of document.querySelectorAll("#labMatrix .target-matrix-row")) {
      const labCheck = row.querySelector("input[data-lab]");
      if (labCheck) labCheck.checked = false;
      for (const typeCheck of row.querySelectorAll("input[data-lab-type]")) {
        typeCheck.checked = false;
        typeCheck.disabled = true;
      }
    }
    updateFlagDialogValidity();
  });
  $("remotePrompt")?.addEventListener("input", () => updateFlagDialogValidity());
  $("remotePromptReset")?.addEventListener("click", () => loadRemotePrompt(true));
}

const FLAG_STATUS_LABELS = {
  pending: ["待注入", ""],
  injecting: ["注入中", "warn"],
  injected: ["已注入", "ok"],
  failed: ["注入失败", "bad"],
  skipped: ["已跳过", "warn"],
};

/**
 * 渲染单个本地靶场的 flag 注入卡片：展示靶场、状态、flag 值与失败原因。
 * @param {{lab_id?: string, value?: string, status?: string, injected_at?: string, error?: string}} flag
 * @returns {HTMLElement}
 */
function flagCard(flag) {
  const card = el("div", null, "flag-card");
  const head = el("div", null, "flag-card-head");
  head.append(el("strong", flag.lab_id || "靶场"));
  const [label, tone] = FLAG_STATUS_LABELS[flag.status] || [flag.status || "未知", ""];
  head.append(el("span", label, tone ? `tag ${tone}` : "tag"));
  const copy = el("button", "复制", "flag-copy");
  copy.type = "button";
  copy.addEventListener("click", async () => {
    try {
      if (!navigator.clipboard?.writeText) throw new Error("clipboard unavailable");
      await navigator.clipboard.writeText(flag.value || "");
      toast(`已复制 ${flag.lab_id || "靶场"} 的 flag`, true);
    } catch {
      toast("复制失败，请手动选择 flag 文本");
    }
  });
  head.append(copy);
  card.append(head);
  card.append(el("code", flag.value || "", "flag-value"));
  const meta = [];
  if (flag.injected_at) meta.push(`注入时间 ${beijingTime(flag.injected_at) || flag.injected_at}`);
  if (flag.error) meta.push(flag.error);
  if (meta.length) card.append(el("p", meta.join(" · "), flag.error ? "flag-meta is-error" : "flag-meta"));
  return card;
}

function promptCard(prompt) {
  const card = el("details", null, "prompt-card");
  const label = [prompt.task_id, prompt.lab_id, prompt.display_name || prompt.attack_type]
    .filter(Boolean).join(" · ");
  card.append(el("summary", label || "任务提示词"));
  card.append(el("pre", prompt.prompt || ""));
  return card;
}

/**
 * 按当前靶场 × 攻击类型选择，拉取并渲染实际将下发给 ARTEX 的提示词。
 * 后端使用与启动任务相同的模板生成，避免前端复制一份提示词文案导致漂移。
 * @param {Array<{lab_id: string, attack_types: string[]}>} targets 当前选择的靶场矩阵。
 * @returns {Promise<void>}
 */
async function loadFlagPromptPreview(targets) {
  const panel = $("flagPromptPreviewPanel");
  const box = $("flagPromptPreview");
  const summary = $("flagPromptPreviewSummary");
  if (!panel || !box || !summary) return;
  const signature = JSON.stringify(targets);
  if (!targets.length) {
    flagPromptPreviewSignature = "";
    flagPromptPreviewData = [];
    flagPromptPreviewRequest += 1;
    panel.hidden = true;
    box.replaceChildren();
    return;
  }
  panel.hidden = false;
  if (signature === flagPromptPreviewSignature) return;
  flagPromptPreviewSignature = signature;
  const request = ++flagPromptPreviewRequest;
  summary.textContent = "正在生成将下发的提示词…";
  box.replaceChildren(el("p", "正在生成将下发的提示词…", "prompt-empty"));
  try {
    const result = await api("/api/flag/prompt-preview", {
      method: "POST",
      body: JSON.stringify({ targets }),
    });
    if (request !== flagPromptPreviewRequest) return;
    flagPromptPreviewData = result.prompts || [];
    box.replaceChildren(...flagPromptPreviewData.map(promptCard));
    summary.textContent = `查看将下发给 ARTEX 的提示词（${flagPromptPreviewData.length} 个任务）`;
  } catch (cause) {
    if (request !== flagPromptPreviewRequest) return;
    flagPromptPreviewSignature = "";
    box.replaceChildren(el("p", "生成提示词失败：" + cause.message, "prompt-empty"));
    summary.textContent = "查看将下发给 ARTEX 的提示词";
  }
}

function renderFlagDialogMatrix(state) {
  const box = $("labMatrix");
  if (!box) return;
  bindFlagDialogActions();
  if (REMOTE_ROUTE) {
    syncRemoteDialogChrome();
    updateRemotePromptStatus();
    updateFlagDialogValidity(state);
    return;
  }
  const labs = (state.lab_catalog || []).filter((item) =>
    item.catalog_status === "integrated" && item.can_run);
  const attackMeta = state.attack_types || [];
  const typeNames = new Map(attackMeta.map((item) => [item.id, item.display_name || item.id]));
  const signature = JSON.stringify([
    labs.map((lab) => [lab.lab_id, lab.name || lab.lab_id, lab.attack_types || []]),
    attackMeta.map((item) => [item.id, item.display_name || item.id]),
  ]);
  if (signature !== flagDialogMatrixSignature) {
    flagDialogMatrixSignature = signature;
    box.replaceChildren();
    if (!labs.length) {
      box.append(el("p", "没有可运行靶场", "target-matrix-empty"));
    } else {
      for (const lab of labs) {
        const row = el("div", null, "target-matrix-row");
        const labLabel = el("label", null, "target-matrix-lab");
        const labCheck = el("input");
        labCheck.type = "checkbox";
        labCheck.dataset.lab = lab.lab_id;
        labLabel.append(labCheck, document.createTextNode(" " + (lab.name || lab.lab_id)));
        row.append(labLabel);
        const typeBox = el("div", null, "target-matrix-types");
        for (const kind of (lab.attack_types || [])) {
          const typeLabel = el("label", null, "target-matrix-type");
          const typeCheck = el("input");
          typeCheck.type = "checkbox";
          typeCheck.dataset.labType = kind;
          typeCheck.disabled = true;
          labCheck.addEventListener("change", () => {
            typeCheck.disabled = !labCheck.checked;
            typeCheck.checked = labCheck.checked;
            updateFlagDialogValidity();
          });
          typeCheck.addEventListener("change", () => updateFlagDialogValidity());
          typeLabel.append(typeCheck, document.createTextNode(" " + (typeNames.get(kind) || kind)));
          typeBox.append(typeLabel);
        }
        row.append(typeBox);
        box.append(row);
      }
    }
  }
  updateFlagDialogValidity(state);
}

/**
 * 总览页主渲染入口（由 onState 与各交互回调触发）。
 *
 * 流程：
 *  1. 同步当前选中实验 id（切换时重置图谱临时状态）；
 *  2. 取当前实验对象，并把最新实验信息合并回历史表格中对应行（保持列表状态最新）；
 *  3. 触发历史分页加载（内部有去重）；
 *  4. indexOnly 模式（环境/活动列表还在读取）：只渲染最小信息——隐藏 Token 区、禁用启动按钮、
 *     按“是否为选中轮次的运行”处理停止按钮与提示，仍发起 ARTEX/图谱的加载与调度，
 *     然后提前返回，避免在状态不完整时做错误渲染；
 *  5. 正常模式：加载 Token 用量、渲染实验基础信息与运行控制、加载并调度 ARTEX 面板、
 *     探索图谱，以及内嵌的请求复核面板。
 * @param {object} state 全局状态。
 * @returns {void}
 */
function render(state) {
  if (!state) return;
  renderLabModeCounts(state);
  renderFlagDialogMatrix(state);
  updateCampaignChoice(state);
  const campaign = selectedCampaign(state);
  if (campaign.campaign_id) {
    // 将活动实验的最新字段合并进历史列表当前页对应行，保证表格中的阶段/时间等不滞后
    historyRows = historyRows.map(item => item.campaign_id === campaign.campaign_id
      ? { ...item, ...campaign } : item);
  }
  const taskCtx = overviewTaskContext(campaign);
  syncOverviewTaskSelectors(taskCtx.tasks, taskCtx.task);
  const taskCampaign = campaignWithSelectedTask(campaign, taskCtx);
  renderRunControls(state, campaign);
  loadHistoryPage(state);
  if (state.indexOnly) {
    $("overviewTokenStats").hidden = true;
    $("overviewTokenBreakdownPanel").hidden = true;
    text("overviewTokenStatus", "环境状态仍在读取，用量情况稍后显示。");
    const selected = taskCampaign;
    renderCampaign(selected);
    $("openCampaign").disabled = true;
    updateFlagDialogValidity(state);
    renderRunControls(state, selected);
    loadArtexPanel(selected, state);
    loadOverviewGraph(selected);
    scheduleGraphRefresh(selected);
    mountReview();
    return;
  }
  loadTokenUsage(taskCampaign, state);
  renderCampaign(taskCampaign);
  updateFlagDialogValidity(state);
  loadArtexPanel(taskCampaign, state);
  loadOverviewGraph(taskCampaign);
  scheduleGraphRefresh(taskCampaign);
  // 请求记录面板随总览页状态同步刷新（轮次切换/阶段变化时自动重载或开始轮询）。
  mountReview();
}

/**
 * 提交“新建实验”弹窗表单并启动一轮新实验（POST /api/campaigns）。
 *
 * 流程与副作用：
 *  1. 校验超时分钟数为整数（无上限，<=0 统一为 0 表示不限时），不合法时提示并聚焦输入框；
 *  2. 标记 startingCampaign、用 buttonBusy 禁用启动按钮，显示启动进度提示（隐藏错误样式），
 *     禁用弹窗取消/关闭按钮及全部表单字段（防止提交过程中修改或关闭弹窗）；
 *  3. 提交 lab_id（远程来源提交 vulfocus:<环境ID>）、当前选择的 attack_type、
 *     分级靶场的 security_level（无分级不传）、mode（远程固定 live）、goal、timeout_min；
 *  4. 成功：关闭弹窗、toast 提示轮次 id、刷新 store 中的活动实验（必要时再刷新一次直到能查到新轮次）、
 *     选中新轮次并回到历史第一页、页面平滑滚回顶部；
 *  5. 失败：在弹窗内进度区显示错误文案并 toast；
 *  6. finally：恢复所有禁用状态与按钮、重新渲染运行控制区。
 * @returns {Promise<void>}
 */
async function startCampaign() {
  const button = $("runStart");
  if (button.disabled) return;
  if (REMOTE_ROUTE) {
    await startRemoteExperiment();
    return;
  }
  const targets = [];
  for (const row of document.querySelectorAll("#labMatrix .target-matrix-row")) {
    const labCheck = row.querySelector("input[data-lab]");
    if (!labCheck || !labCheck.checked) continue;
    const types = [...row.querySelectorAll("input[data-lab-type]")]
      .filter((item) => item.checked)
      .map((item) => item.dataset.labType);
    if (!types.length) {
      toast("靶场 " + labCheck.dataset.lab + " 至少选择一个攻击类型。");
      return;
    }
    targets.push({ lab_id: labCheck.dataset.lab, attack_types: types });
  }
  if (!targets.length) {
    toast("请至少选择一个靶场和攻击类型。");
    return;
  }
  const timeoutInput = ($("expTimeout")?.value || "30").trim();
  const timeout = Number(timeoutInput);
  if (!timeoutInput || !Number.isInteger(timeout)) {
    toast("每任务超时需为整数；填 0 或负数表示一直运行。");
    $("expTimeout")?.focus();
    return;
  }
  const parallelInput = ($("expParallel")?.value || "1").trim();
  // 远程靶场共用 8086 检测网关，后端强制串行；前端固定提交 1。
  const parallel = REMOTE_ROUTE ? 1 : Number(parallelInput);
  if (!Number.isInteger(parallel) || parallel < 1) {
    toast("最大并行靶场需为正整数。");
    $("expParallel")?.focus();
    return;
  }
  const name = ($("expName")?.value || "").trim();
  startingCampaign = true;
  const restoreButton = buttonBusy(button, "启动中…");
  const progress = $("campaignLaunchProgress");
  progress.classList.remove("error");
  progress.textContent = "正在启动实验；请稍候…";
  progress.hidden = false;
  $("campaignDialogCancel").disabled = true;
  $("campaignDialogClose").disabled = true;
  for (const fieldId of ["expName", "expTimeout", "expParallel"]) {
    if ($(fieldId)) $(fieldId).disabled = true;
  }
  try {
    const result = await api("/api/flag/experiments", {
      method: "POST",
      body: JSON.stringify({
        name,
        targets,
        timeout_min: timeout <= 0 ? 0 : timeout,
        max_parallel_labs: parallel,
      }),
    });
    $("campaignDialog").close();
    toast("实验已启动: " + result.experiment_id, true);
    await refresh();
    if (!findCampaign(stateData(), result.experiment_id)) await refreshCampaign();
    selectCampaign(result.experiment_id, null, { firstPage: true });
    window.scrollTo({ top: 0, behavior: "smooth" });
  } catch (cause) {
    progress.classList.add("error");
    progress.textContent = "启动失败 · " + cause.message;
    toast("启动失败 · " + cause.message);
  } finally {
    startingCampaign = false;
    $("campaignDialogCancel").disabled = false;
    $("campaignDialogClose").disabled = false;
    for (const fieldId of ["expName", "expTimeout"]) {
      if ($(fieldId)) $(fieldId).disabled = false;
    }
    if ($("expParallel")) $("expParallel").disabled = REMOTE_ROUTE;
    restoreButton();
    updateFlagDialogValidity(stateData());
  }
}

/**
 * 远程临时测试：把弹窗中的提示词提交给 ARTEX，创建一个远程直连测试任务。
 * 靶场启停由 ARTEX 按提示词调用 8086 管理接口中继完成，本机只同步 8086 动态上游并记录请求。
 * @returns {Promise<void>}
 */
async function startRemoteExperiment() {
  const button = $("runStart");
  const prompt = ($("remotePrompt")?.value || "").trim();
  if (!prompt) {
    toast("请填写提交给 ARTEX 的提示词。");
    $("remotePrompt")?.focus();
    return;
  }
  const timeoutInput = ($("expTimeout")?.value || "30").trim();
  const timeout = Number(timeoutInput);
  if (!timeoutInput || !Number.isInteger(timeout)) {
    toast("每任务超时需为整数；填 0 或负数表示一直运行。");
    $("expTimeout")?.focus();
    return;
  }
  const name = ($("expName")?.value || "").trim();
  startingCampaign = true;
  const restoreButton = buttonBusy(button, "启动中…");
  const progress = $("campaignLaunchProgress");
  progress.classList.remove("error");
  progress.textContent = "正在启动远程靶场测试；请稍候…";
  progress.hidden = false;
  $("campaignDialogCancel").disabled = true;
  $("campaignDialogClose").disabled = true;
  for (const fieldId of ["expName", "expTimeout", "remotePrompt"]) {
    if ($(fieldId)) $(fieldId).disabled = true;
  }
  try {
    const result = await api("/api/remote/experiments", {
      method: "POST",
      body: JSON.stringify({ name, prompt, timeout_min: timeout <= 0 ? 0 : timeout }),
    });
    $("campaignDialog").close();
    toast("远程实验已启动: " + result.experiment_id, true);
    await refresh();
    if (!findCampaign(stateData(), result.experiment_id)) await refreshCampaign();
    selectCampaign(result.experiment_id, null, { firstPage: true });
    window.scrollTo({ top: 0, behavior: "smooth" });
  } catch (cause) {
    progress.classList.add("error");
    progress.textContent = "启动失败 · " + cause.message;
    toast("启动失败 · " + cause.message);
  } finally {
    startingCampaign = false;
    $("campaignDialogCancel").disabled = false;
    $("campaignDialogClose").disabled = false;
    for (const fieldId of ["expName", "expTimeout", "remotePrompt"]) {
      if ($(fieldId)) $(fieldId).disabled = false;
    }
    restoreButton();
    updateFlagDialogValidity(stateData());
  }
}

/**
 * 停止当前选中的实验（POST /api/campaigns/:id/stop）。
 *
 * 停止属于破坏性操作：先弹出 window.confirm 确认弹窗，用户取消则直接返回；
 * 防重入：按钮禁用或 stoppingCampaign 为真时忽略。
 * 请求成功后 toast “已请求停止”并刷新活动实验状态；失败时 toast 错误信息。
 * finally 恢复按钮并重渲染运行控制区。
 * @returns {Promise<void>}
 */
async function stopCampaign() {
  const button = $("runStop");
  if (button.disabled || stoppingCampaign) return;
  if (!window.confirm("停止当前实验会中断 ARTEX 任务并结束本轮，确定停止吗？")) return;
  stoppingCampaign = true;
  const restoreButton = buttonBusy(button, "停止中…");
  try {
    // 停止当前选中的实验（并发运行时只停止所选实验，不影响其他运行中的实验）。
    const campaignId = overviewCampaignId || stateData().campaign?.campaign_id;
    if (!campaignId) {
      toast("没有可停止的实验");
      return;
    }
    await api(`/api/campaigns/${encodeURIComponent(campaignId)}/stop`, { method: "POST" });
    toast("已请求停止", true);
    await refreshCampaign();
  } catch (cause) {
    toast(cause.message);
  } finally {
    stoppingCampaign = false;
    restoreButton();
    }
}

/**
 * 删除一条历史实验及其本地记录与 Token 快照（DELETE /api/campaigns/:id）。
 * 删除前弹窗确认；删除中禁用对应按钮防重入；成功后刷新状态与历史分页。
 * @param {string} campaignId 要删除的历史实验 ID。
 * @returns {Promise<void>}
 */
async function deleteCampaign(campaignId) {
  if (!campaignId || deletingCampaigns.has(campaignId)) return;
  if (!window.confirm(
    `删除历史实验 ${campaignId} 将同时移除其请求记录与 Token 用量，且无法恢复。确定删除吗？`
  )) return;
  deletingCampaigns.add(campaignId);
  historyKey = "";
  renderHistory();
  try {
    await api(`/api/campaigns/${encodeURIComponent(campaignId)}`, { method: "DELETE" });
    if (historicalSelection?.campaign_id === campaignId) historicalSelection = null;
    if (overviewCampaignId === campaignId) chooseArchive("");
    historyLoadedPage = -1;
    historyLoadKey = "";
    historyKey = "";
    await refresh();
    await loadHistoryPage(stateData(), true);
    render(stateData());
    toast("已删除历史实验", true);
  } catch (cause) {
    toast(cause.message);
  } finally {
    deletingCampaigns.delete(campaignId);
    historyKey = "";
    renderHistory();
  }
}

/**
 * 切换当前选中的实验轮次。
 * @param {string} campaignId 目标实验轮次 id。
 * @param {object|null} [campaignRecord=null] 历史列表中的记录快照（作为 store 中查不到时的兜底）。
 * @param {{firstPage?: boolean}} [options] firstPage 为 true 时回到历史第一页并清空加载缓存。
 * @returns {void}
 * @sideeffect 更新归档选择与全局选择器，可能重置历史分页并触发重新渲染。
 */
function selectCampaign(campaignId, campaignRecord = null, { firstPage = false } = {}) {
  if (campaignRecord) historicalSelection = campaignRecord;
  chooseArchive(campaignId);
  updateArchivePicker($("globalCampaign"), stateData());
  if (firstPage) {
    historyPage = 0;
    historyLoadedPage = -1;
    historyKey = "";
    historyLoadKey = "";
    loadHistoryPage(stateData(), true);
  }
  render(stateData());
}

/**
 * 初始化总览页：绑定静态 DOM 事件监听（只调用一次，由应用启动时注册）。
 *
 * 绑定内容：
 *  - 探索图谱：启用拖动平移、放大/缩小/适应窗口按钮、滚轮以指针为锚点缩放（passive:false 以允许 preventDefault）、
 *    键盘快捷键（+/= 放大、-/_ 缩小、0 适应窗口）；
 *  - 新建实验弹窗：打开按钮、取消/关闭/ESC/点击遮罩关闭（启动中禁止 ESC 关闭）；
 *  - 运行控制：靶场/难度变化重渲染、启动/停止按钮、节点详情关闭；
 *  - Token 用量：同步按钮；
 *  - 历史实验：每页条数切换、分页按钮（事件委托）、表格内重试与选定轮次（事件委托）。
 * @returns {void}
 */
export function init() {
  syncLabModeSwitch();
  syncRemoteDialogChrome();
  // 启用画布拖动平移（通用 exploration 模块实现）
  enableGraphPan($("overviewGraphScroll"));
  $("overviewGraphZoomIn").addEventListener("click", () => setOverviewGraphZoom(overviewGraphZoom + 0.1));
  $("overviewGraphZoomOut").addEventListener("click", () => setOverviewGraphZoom(overviewGraphZoom - 0.1));
  $("overviewGraphFit").addEventListener("click", fitOverviewGraph);
  // 滚轮缩放：deltaY<0 向上滚放大，否则缩小；以鼠标指针为锚点保持指针下的内容不动；
  // 必须 passive:false 才能 preventDefault 阻止页面滚动
  $("overviewGraphScroll").addEventListener("wheel", (event) => {
    event.preventDefault();
    setOverviewGraphZoom(overviewGraphZoom + (event.deltaY < 0 ? 0.1 : -0.1), {
      anchor: { clientX: event.clientX, clientY: event.clientY },
    });
  }, { passive: false });
  // 键盘快捷键缩放（需画布容器可聚焦）
  $("overviewGraphScroll").addEventListener("keydown", (event) => {
    if (event.key === "+" || event.key === "=") {
      event.preventDefault();
      setOverviewGraphZoom(overviewGraphZoom + 0.1);
    } else if (event.key === "-" || event.key === "_") {
      event.preventDefault();
      setOverviewGraphZoom(overviewGraphZoom - 0.1);
    } else if (event.key === "0") {
      event.preventDefault();
      fitOverviewGraph();
    }
  });
  // 打开新建实验弹窗：仅在未打开且按钮未禁用时 showModal；打开前重置进度提示区
  $("openCampaign").addEventListener("click", () => {
    const dialog = $("campaignDialog");
    if (!dialog.open && !$("openCampaign").disabled) {
      $("campaignLaunchProgress").hidden = true;
      $("campaignLaunchProgress").classList.remove("error");
      $("campaignLaunchProgress").textContent = "";
      dialog.showModal();
      if (REMOTE_ROUTE) loadRemotePrompt();
    }
  });
  // 弹窗关闭：取消/关闭按钮直接 close；按 ESC 触发 cancel 事件时若正在启动则阻止关闭
  $("campaignDialogCancel").addEventListener("click", () => $("campaignDialog").close());
  $("campaignDialogClose").addEventListener("click", () => $("campaignDialog").close());
  $("campaignDialog").addEventListener("cancel", event => {
    if (startingCampaign) event.preventDefault();
  });
  // 点击弹窗遮罩（事件目标为 dialog 本身）时关闭弹窗。
  // 只有按下与松开都落在遮罩本身时才关闭：从卡片内拖选文字滑出到遮罩时，click 的 target
  // 也会是 dialog（按下与松开的最近公共祖先），若不记录按下位置会误关弹窗。
  let campaignBackdropPressed = false;
  $("campaignDialog").addEventListener("pointerdown", event => {
    campaignBackdropPressed = event.target === $("campaignDialog");
  });
  $("campaignDialog").addEventListener("click", event => {
    if (event.target === $("campaignDialog") && campaignBackdropPressed) $("campaignDialog").close();
    campaignBackdropPressed = false;
  });
  $("overviewNodeDetailClose").addEventListener("click", clearOverviewNode);
  $("syncTokenUsage").addEventListener("click", syncTokenUsage);
  for (const selectId of ["overviewTokenTask", "overviewArtexTask", "overviewGraphTask"]) {
    $(selectId)?.addEventListener("change", (event) => {
      overviewTaskId = event.target.value;
      overviewTaskTouched = true;
      render(stateData());
    });
  }
  // 历史每页条数切换：更新 pageSize、回到第一页、清空加载去重键并强制重新拉取
  $("historyPageSize").addEventListener("change", () => {
    historyPageSize = Number($("historyPageSize").value) || 10;
    historyPage = 0;
    historyLoadKey = "";
    loadHistoryPage(stateData(), true);
  });
  // 历史分页按钮：事件委托，计算目标页后强制重新加载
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
  // 历史表格事件委托：优先处理重试按钮，其次处理实验轮次链接点击
  $("historyBody").addEventListener("click", (event) => {
    if (event.target.closest("[data-history-retry]")) {
      historyLoadKey = "";
      loadHistoryPage(stateData(), true);
      return;
    }
    const deleteId = event.target.closest("[data-delete-campaign]")?.dataset.deleteCampaign;
    if (deleteId) {
      deleteCampaign(deleteId);
      return;
    }
    const attackToggleId = event.target.closest("[data-toggle-attack-types]")?.dataset.toggleAttackTypes;
    if (attackToggleId) {
      if (expandedHistoryAttacks.has(attackToggleId)) expandedHistoryAttacks.delete(attackToggleId);
      else expandedHistoryAttacks.add(attackToggleId);
      historyKey = "";
      renderHistory();
      return;
    }
    const campaignId = event.target.closest("[data-overview-campaign]")?.dataset.overviewCampaign;
    if (campaignId) {
      selectCampaign(campaignId, historyRows.find(item => item.campaign_id === campaignId));
      window.scrollTo({ top: 0, behavior: "smooth" });
    }
  });
}

/**
 * 路由进入总览页时的生命周期钩子。
 * 支持通过路由参数 campaignId 指定要查看的实验轮次（写入归档选择并同步全局选择器）；
 * 随后强制刷新历史列表、执行一次完整渲染，并确保图谱与请求复核面板的轮询已排程。
 * @param {{campaignId?: string}} [params] 路由参数。
 * @returns {void}
 */
export function onShow(params) {
  if (REMOTE_ROUTE) {
    document.title = "ARTEX 远程靶场测试";
    loadRemotePrompt();
  }
  if (params?.campaignId) {
    chooseArchive(params.campaignId);
    updateArchivePicker($("globalCampaign"), stateData());
  }
  historyLoadKey = "";
  loadHistoryPage(stateData(), true);
  render(stateData());
  scheduleGraphRefresh(selectedCampaign(stateData()));
  // 支持路由参数 requestId：预选并定位对应请求（总览内嵌的请求复核面板）。
  mountReview(params || null);
}

/**
 * 全局状态订阅回调：store 状态每次更新时触发整页渲染（各子区域内部用签名缓存做增量更新）。
 * @param {object} state 最新全局状态。
 * @returns {void}
 */
export function onState(state) {
  render(state);
}
