/*
 * 模块：dashboard/static/js/core/router.js
 * 职责：单页应用的前端路由与页面生命周期调度。维护已注册视图表与当前页面/参数，切换 section[data-page] 的显隐、
 *       同步侧栏按钮 aria-current 与全局实验选择器可见性，并向当前页面分发 store 状态更新。
 * 页面模块约定（可选钩子）：
 * - id：视图唯一标识，与 data-view / data-page 属性一致；
 * - init()：启动时调用一次，用于缓存 DOM 与绑定一次性事件；
 * - onShow(params)：切换到该页面时调用；
 * - onState(state)：收到状态快照或页面显示时调用。
 */

// 读取最新状态快照：切换页面后立即把已有状态推给新页面，避免等待下一次轮询。
import { getState } from "./store.js";

// 视图注册表：name -> view 模块对象（含 id 与可选生命周期钩子）。
const views = new Map();
// 保存当前页面名称和导航参数，供其他界面模块读取。
let active = "";
let activeParams = null;

/**
 * 注册一个页面视图模块。
 * @param {string} name 视图名称（应与 view.id 一致）。
 * @param {object} view 视图模块，可包含 init/onShow/onState 钩子。
 * @returns {void}
 */
export function register(name, view) {
  // 页面模块按名称注册，导航时通过名称查找。
  views.set(name, view);
}

/**
 * 返回当前激活的视图名称。
 * @returns {string} 视图名；尚未进入任何页面时为空字符串。
 */
export function currentView() {
  return active;
}

/**
 * 返回最近一次 showView 传入的导航参数。
 * @returns {*|null} 当前页面参数；默认 null。
 */
export function currentParams() {
  return activeParams;
}

/**
 * 切换到指定视图并执行页面生命周期。
 * 副作用：
 * 1. 记录 active/activeParams；
 * 2. 仅在 overview 页显示全局实验轮次选择器；
 * 3. 同步侧栏 [data-view] 按钮的 aria-current="page"；
 * 4. 通过 hidden 属性切换所有 [data-page] 区块，保留页面 DOM 与滚动状态；
 * 5. 调用新视图 onShow(params)，随后用 store 现有状态调用 onState(state)。
 * @param {string} name 目标视图名称；未注册时直接忽略。
 * @param {*} [params=null] 传给视图的导航参数。
 * @returns {void}
 */
export function showView(name, params = null) {
  // 未注册的页面直接忽略，避免改变当前界面状态。
  const view = views.get(name);
  if (!view) return;
  active = name;
  activeParams = params;
  const campaignPicker = document.getElementById("globalCampaign")?.closest(".archive-picker");
  // 只在需要选择归档记录的页面显示公共选择器（总览页，请求复核面板已合并到总览）；检测器和设置页隐藏。
  if (campaignPicker) campaignPicker.hidden = name !== "overview";
  for (const button of document.querySelectorAll("[data-view]")) {
    // 同步导航按钮的可访问性属性。
    if (button.dataset.view === name) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  for (const page of document.querySelectorAll("[data-page]")) {
    // 保留页面 DOM，通过 hidden 属性切换可见状态。
    page.hidden = page.dataset.page !== name;
  }
  // 页面显示后调用可选的生命周期回调，并同步已有状态。
  view.onShow?.(params);
  const state = getState();
  if (state) view.onState?.(state);
}

/**
 * 导航到指定视图的语义化别名（当前与 showView 行为一致）。
 * @param {string} name 目标视图名称。
 * @param {*} [params=null] 导航参数。
 * @returns {void}
 */
export function navigate(name, params = null) {
  showView(name, params);
}

/**
 * 将最新状态分发给当前可见页面。
 * 性能考虑：隐藏页面不调用 onState，避免后台页面无谓渲染；其数据会在下次 showView 时通过 onState 补齐。
 * @param {object} state 全局状态快照。
 * @returns {void}
 */
export function dispatchState(state) {
  // 只通知当前可见页面，避免隐藏页面重复渲染。
  views.get(active)?.onState?.(state);
}
