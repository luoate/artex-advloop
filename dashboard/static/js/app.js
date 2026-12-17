/*
 * 模块：dashboard/static/js/app.js
 * 职责：控制台前端入口。加载各页面视图模块，绑定全局导航、状态刷新与实验归档选择器，
 *       订阅 core/store.js 的轮询状态并渲染页头壳层（状态时间戳与环境徽标），最后启动轮询并默认进入总览页。
 * 数据流：store 轮询后端接口并提供 getState()/updatedAt()/getError()；subscribe 回调中依次
 *         renderShell -> updateArchivePicker -> dispatchState，把最新状态分发给当前可见页面。
 * 约定：views 数组中的模块需导出 id 以及可选的 init/onShow/onState 生命周期方法。
 */

// 基础 DOM 与路由工具：$ 按 id 取元素，beijingTime 统一北京时间格式，buttonBusy 管理按钮加载态，escapeHtml 防止 HTML 注入。
import { $, beijingTime, buttonBusy, escapeHtml, prepareFields } from "./core/dom.js";
// 路由：register 注册页面，showView 切换可见页面，dispatchState 只向当前页推送状态。
import { dispatchState, register, showView } from "./core/router.js";
// 全局实验轮次选择器：绑定下拉变更/跟随最新按钮，并在状态更新时填充选项。
import { bindArchivePicker, updateArchivePicker } from "./core/campaigns.js";
// 状态仓库：getState 读取快照，getError 读取实时轮询错误，refresh 手动刷新，startPolling 启动定时轮询，subscribe 订阅变更。
import { getError, getState, refresh, startPolling, subscribe, updatedAt } from "./core/store.js";
// 三个功能页面视图模块，每个模块导出 id 与生命周期钩子（请求复核已合并进总览页）。
import * as overview from "./views/overview.js";
import * as settings from "./views/settings.js";
import * as detector from "./views/detector.js";

// 视图注册顺序：总览、检测器配置、环境与设置；顺序与侧栏导航及 router 注册无关，仅用于初始化。
const views = [overview, detector, settings];

// 启动时统一整理页面表单字段：为缺少 name 的控件补 name=id，设置 autocomplete="off"，并关闭敏感/搜索字段拼写检查。
prepareFields();
// 上次渲染的状态徽标 HTML 签名，用于避免每次轮询都重写 #pills 的 innerHTML。
let pillsSignature = "";

/**
 * 生成一个页头环境状态徽标 HTML 片段。
 * @param {string} label 徽标名称（如 ARTEX、LLM、靶场、网关）。
 * @param {string} value 徽标显示值（动态文本需经 escapeHtml 转义后再拼接）。
 * @param {string} level 状态圆点样式类：ok / warn / bad（对应 .dot.ok 等）。
 * @returns {string} 包含状态圆点、名称和加粗值的 pill HTML 字符串。
 */
function pill(label, value, level) {
  // label 与 value 都来自后端状态，拼接前必须转义，防止状态文本破坏 HTML 结构或造成注入。
  return `<span class="pill"><span class="dot ${level}"></span>${escapeHtml(label)} <b>${escapeHtml(value)}</b></span>`;
}

/**
 * 将两个布尔判断映射为状态颜色等级。
 * @param {boolean} ok 是否正常；正常返回 "ok"。
 * @param {boolean} soft 异常时是否降级为警告；true 返回 "warn"，否则返回 "bad"。
 * @returns {"ok"|"warn"|"bad"} 对应的 .dot 修饰类名。
 */
function level(ok, soft) {
  return ok ? "ok" : (soft ? "warn" : "bad");
}

/**
 * 渲染全局页头状态区（时间戳、重试按钮与环境徽标）。
 * 副作用：更新 #statusStamp 文本与类名、#refreshState 的 hidden 属性，以及 #pills 的 innerHTML。
 * 注意：当 state 为 null 或仅包含本地归档索引（indexOnly）时，仅更新时间戳并隐藏徽标，等待完整环境状态返回。
 * @param {object|null} state store 提供的全局状态快照。
 */
function renderShell(state) {
  // updatedAt() 返回 ISO 时间字符串，beijingTime 转换为北京时间日期时间；slice(11) 只取 "HH:MM:SS" 部分显示。
  const stamp = beijingTime(updatedAt()).slice(11);
  // 实时轮询失败时 getError() 非空，用于把时间戳标记为过期并提供手动重试入口。
  const stale = Boolean(getError());
  // 根据是否有错误、是否存在上次更新时间，选择对应的状态提示文案。
  $("statusStamp").textContent = stale
    ? (stamp ? "状态刷新失败 · 上次更新 " + stamp : "状态暂时不可用")
    : stamp ? "更新于 " + stamp : "归档已加载 · 正在读取环境状态";
  // stale 类将时间戳标红加粗；loading-message 在尚无时间戳且非错误时显示旋转加载指示器。
  $("statusStamp").classList.toggle("stale", stale);
  $("statusStamp").classList.toggle("loading-message", !stamp && !stale);
  // 仅刷新失败时显示“重试”按钮。
  $("refreshState").hidden = !stale;
  // 刷新失败或仅有本地归档索引（缺少环境信息）时隐藏环境徽标，避免显示不完整/过期数据。
  $("pills").hidden = stale || Boolean(state?.indexOnly);
  if (!state || state.indexOnly) return;
  // 从状态快照中提取各子系统的默认空对象，避免字段缺失导致异常。
  const artex = state.artex || {};
  const llm = artex.llm || {};
  const gateway = state.gateway || {};
  // 从靶场目录中筛选“已接入且允许运行”的靶场，用于统计运行比例。
  const integratedLabs = (state.lab_catalog || []).filter((item) => item.catalog_status === "integrated" && item.can_run);
  const runningLabs = integratedLabs.filter((item) => item.running).length;
  // 靶场文案：有运行中靶场时显示 "运行数/总数 运行"，否则显示“全部关闭”；对应圆点颜色为 ok/warn。
  const labText = runningLabs ? `${runningLabs}/${integratedLabs.length} 运行` : "全部关闭";
  const labLevel = runningLabs ? "ok" : "warn";
  // LLM 文案：已配置时优先显示模型名，其次 provider，最后回退“已配置”；未配置显示“未配置”。
  const llmText = llm.configured ? (llm.model || llm.provider || "已配置") : "未配置";
  // 依次生成 ARTEX、LLM、靶场、网关四个状态徽标：
  // - ARTEX：reachable 为 false 显示“不可达”（bad）；在线但未连接显示“在线”（warn）；已连接显示“已连接”（ok）；
  // - LLM：未配置为软警告（warn）而非错误；
  // - 网关：ok 为真显示模式或“在线”（ok），否则“离线”（bad）。
  const html = [
    pill("ARTEX", artex.reachable ? (artex.connected ? "已连接" : "在线") : "不可达",
      level(artex.reachable && artex.connected, artex.reachable)),
    pill("LLM", llmText, level(Boolean(llm.configured), true)),
    pill("靶场", labText, labLevel),
    pill("网关", gateway.ok ? (gateway.mode || "在线") : "离线", level(Boolean(gateway.ok), false)),
  ].join("");
  // 签名比较优化：只有生成的 HTML 与上次不同才写入 DOM，减少轮询期间的无谓重排与事件丢失。
  if (html !== pillsSignature) {
    pillsSignature = html;
    $("pills").innerHTML = html;
  }
}

// 初始化所有视图模块并注册到 router：init 可选，用于提前缓存 DOM 引用与绑定页面内事件；register 以 view.id 为键。
for (const view of views) {
  view.init?.();
  register(view.id, view);
}

// 绑定侧栏导航按钮：点击时按 data-view 切换页面（router 会同步 aria-current 与页面 hidden 状态）。
for (const button of document.querySelectorAll("[data-view]")) {
  button.addEventListener("click", () => showView(button.dataset.view));
}

// 页头“重试”按钮：手动触发一次全量刷新（实验实时状态 + 环境状态），期间显示“刷新中…”加载态并在结束后恢复。
$("refreshState").addEventListener("click", async () => {
  const restore = buttonBusy($("refreshState"), "刷新中…");
  try { await refresh(); }
  finally { restore(); }
});
// 绑定全局实验选择器：用户切换归档或点击“跟随最新”后，立即刷新下拉框选项并把当前状态重新分发给可见页面。
bindArchivePicker($("globalCampaign"), () => {
  const state = getState();
  updateArchivePicker($("globalCampaign"), state);
  dispatchState(state);
});
// 订阅 store 状态变更：每次轮询成功/失败后依次更新壳层状态、归档选择器，并通知当前可见页面重绘。
subscribe((state) => {
  renderShell(state);
  updateArchivePicker($("globalCampaign"), state);
  dispatchState(state);
});

// 启动轮询：实验实时状态默认 1.2 秒（运行中）/4 秒（空闲兜底），完整环境状态每 20 秒刷新一次，页面隐藏时暂停。
startPolling(1200, 20000);
// 默认进入“实验总览”页；视图未注册时 router 会忽略该调用。
showView("overview");
