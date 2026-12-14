import { $, beijingTime, escapeHtml } from "./core/dom.js";
import { dispatchState, register, showView } from "./core/router.js";
import { bindArchivePicker, updateArchivePicker } from "./core/campaigns.js";
import { getError, getState, refresh, startPolling, subscribe, updatedAt } from "./core/store.js";
import * as overview from "./views/overview.js";
import * as reports from "./views/reports.js";
import * as settings from "./views/settings.js";
import * as trace from "./views/trace.js";
import * as detector from "./views/detector.js";

const views = [overview, trace, reports, detector, settings];

function pill(label, value, level) {
  return `<span class="pill"><span class="dot ${level}"></span>${escapeHtml(label)} <b>${escapeHtml(value)}</b></span>`;
}

function level(ok, soft) {
  return ok ? "ok" : (soft ? "warn" : "bad");
}

function renderShell(state) {
  const stamp = beijingTime(updatedAt()).slice(11);
  const stale = Boolean(getError());
  $("statusStamp").textContent = stale
    ? (stamp ? "状态刷新失败 · 上次更新 " + stamp : "状态暂时不可用")
    : stamp ? "更新于 " + stamp : "归档已加载 · 正在读取环境状态";
  $("statusStamp").classList.toggle("stale", stale);
  $("refreshState").hidden = !stale;
  $("pills").hidden = stale || Boolean(state?.indexOnly);
  if (!state || state.indexOnly) return;
  const artex = state.artex || {};
  const llm = artex.llm || {};
  const lab = state.lab || {};
  const gateway = state.gateway || {};
  const llmText = llm.configured ? (llm.model || llm.provider || "已配置") : "未配置";
  $("pills").innerHTML = [
    pill("ARTEX", artex.reachable ? (artex.connected ? "已连接" : "在线") : "不可达",
      level(artex.reachable && artex.connected, artex.reachable)),
    pill("LLM", llmText, level(Boolean(llm.configured), true)),
    pill("靶场", lab.ok ? "在线" : "离线", level(Boolean(lab.ok), false)),
    pill("网关", gateway.ok ? (gateway.mode || "在线") : "离线", level(Boolean(gateway.ok), false)),
  ].join("");
}

for (const view of views) {
  view.init?.();
  register(view.id, view);
}

for (const button of document.querySelectorAll("[data-view]")) {
  button.addEventListener("click", () => showView(button.dataset.view));
}

$("refreshState").addEventListener("click", refresh);
bindArchivePicker($("globalCampaign"), () => {
  const state = getState();
  updateArchivePicker($("globalCampaign"), state);
  dispatchState(state);
});
subscribe((state) => {
  renderShell(state);
  updateArchivePicker($("globalCampaign"), state);
  dispatchState(state);
});

startPolling(1200, 20000);
showView("overview");
