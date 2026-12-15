import { api } from "../core/api.js";
import { $, badge, buttonBusy, el, text } from "../core/dom.js";
import { getState, refresh } from "../core/store.js";
import { toast } from "../core/toast.js";

export const id = "detector";

let snapshot = null;
let loading = false;
let applying = false;
let dirty = false;

const labNames = { "sqli-labs": "SQLi-Labs", dvna: "DVNA", dvwa: "DVWA", "juice-shop": "OWASP Juice Shop", bwapp: "bWAPP", vulnado: "OWASP Vulnado" };

function renderGateways(gateways = {}) {
  const host = $("detectorGatewayStatuses");
  const state = getState() || {};
  const names = { ...labNames };
  for (const lab of state.labs || []) names[lab.lab_id] = lab.name || names[lab.lab_id] || lab.lab_id;
  const ids = Object.keys(gateways).length ? Object.keys(gateways) : Object.keys(labNames);
  host.replaceChildren(...ids.map((id) => {
    const status = gateways[id] || {};
    const card = el("div", null, "detector-gateway");
    card.append(el("strong", names[id] || id));
    const active = status.ok
      ? `${status.detector || "未知"} · ${status.mode || "未知"}`
      : "离线";
    card.append(el("span", active));
    return card;
  }));
}

function renderSnapshot() {
  if (!snapshot) return;
  const settings = snapshot.settings || snapshot.active || {};
  const active = snapshot.active;
  const model = snapshot.model_service || {};
  badge("detectorStatusTag", active ? "网关在线" : "网关离线", active ? "ok" : "bad");
  badge("detectorSavedTag", snapshot.saved ? "配置已保存" : "运行时配置", snapshot.saved ? "ok" : "");

  const rows = [
    ["检测器", active?.detector === "model" ? "DistilBERT-SVM" : active?.detector === "rules" ? "Rules v0" : "未连接"],
    ["网关模式", active?.mode === "observe" ? "观察 · 放行" : active?.mode === "block" ? "阻断 · 403" : "未知"],
    ["阈值", Number.isFinite(active?.threshold) ? Number(active.threshold).toFixed(2) : "—"],
    ["模型超时", Number.isFinite(active?.model_timeout_s) ? `${Number(active.model_timeout_s).toFixed(1)} 秒` : "—"],
  ];
  $("detectorActiveStatus").replaceChildren(...rows.flatMap(([label, value]) => [el("dt", label), el("dd", value)]));
  renderGateways(snapshot.gateways);

  const modelHealth = $("detectorModelHealth");
  if (model.ready) {
    modelHealth.replaceChildren(
      el("strong", "SVM 推理服务已就绪"),
      el("span", [model.model_version, model.encoder, model.device, `${model.feature_dimensions || 768} 维`].filter(Boolean).join(" · ")),
      el("span", "本机 127.0.0.1:8091"),
    );
  } else {
    modelHealth.replaceChildren(
      el("strong", "SVM 推理服务未就绪"),
      el("span", "运行项目一键启动脚本后再选择模型检测器。"),
    );
  }

  const modelOption = $("detectorType").querySelector('option[value="model"]');
  modelOption.disabled = !model.ready && settings.detector !== "model";
  if (!dirty) {
    $("detectorType").value = settings.detector || "rules";
    $("detectorMode").value = settings.mode || "block";
    $("detectorThresholdInput").value = Number(settings.threshold ?? 0.5).toFixed(2);
    $("detectorTimeoutInput").value = Number(settings.model_timeout_s ?? 3).toFixed(1);
  }
  updateControls();
}

function updateControls() {
  const running = Boolean(getState()?.running);
  const blocked = loading || applying;
  $("applyDetectorConfig").disabled = blocked || running || !snapshot;
  $("reloadDetectorConfig").disabled = blocked;
  $("detectorType").disabled = blocked || running;
  $("detectorMode").disabled = blocked || running;
  $("detectorThresholdInput").disabled = blocked || running;
  $("detectorTimeoutInput").disabled = blocked || running;
  $("resetDetectorConfig").disabled = blocked;
  if (running) text("detectorConfigMessage", "实验运行中。为避免中断请求，当前不能重启检测网关。");
}

async function load() {
  if (loading) return;
  loading = true;
  text("detectorConfigMessage", "正在读取网关配置…");
  $("detectorConfigMessage").classList.add("loading-message");
  const restoreButton = buttonBusy($("reloadDetectorConfig"), "读取中…");
  updateControls();
  try {
    snapshot = await api("/api/detector/config", { signal: AbortSignal.timeout(10000) });
    dirty = false;
    renderSnapshot();
    $("detectorConfigMessage").classList.remove("text-error");
    text("detectorConfigMessage", "配置状态已更新。");
  } catch (cause) {
    $("detectorConfigMessage").classList.add("text-error");
    text("detectorConfigMessage", "读取失败 · " + cause.message);
    toast("读取检测器状态失败 · " + cause.message);
  } finally {
    loading = false;
    $("detectorConfigMessage").classList.remove("loading-message");
    restoreButton();
    updateControls();
  }
}

async function apply() {
  const threshold = Number($("detectorThresholdInput").value);
  const timeout = Number($("detectorTimeoutInput").value);
  if (!Number.isFinite(threshold) || threshold < 0 || threshold > 1) {
    text("detectorConfigMessage", "阈值需在 0 到 1 之间。");
    $("detectorThresholdInput").focus();
    return;
  }
  if (!Number.isFinite(timeout) || timeout < 0.1 || timeout > 60) {
    text("detectorConfigMessage", "模型超时需在 0.1 到 60 秒之间。");
    $("detectorTimeoutInput").focus();
    return;
  }
  applying = true;
  text("detectorConfigMessage", "正在保存配置并重启所有检测网关…");
  $("detectorConfigMessage").classList.add("loading-message");
  const restoreButton = buttonBusy($("applyDetectorConfig"), "应用中…");
  updateControls();
  try {
    snapshot = await api("/api/detector/config", {
      method: "POST",
      body: JSON.stringify({
        detector: $("detectorType").value,
        mode: $("detectorMode").value,
        threshold,
        model_timeout_s: timeout,
      }),
      signal: AbortSignal.timeout(90000),
    });
    dirty = false;
    renderSnapshot();
    $("detectorConfigMessage").classList.remove("text-error");
    text("detectorConfigMessage", "已应用；所有网关都已按新配置就绪。");
    toast("检测器配置已应用", true);
    refresh();
  } catch (cause) {
    $("detectorConfigMessage").classList.add("text-error");
    text("detectorConfigMessage", "应用失败 · " + cause.message);
    toast("检测器配置应用失败 · " + cause.message);
    await load();
  } finally {
    applying = false;
    $("detectorConfigMessage").classList.remove("loading-message");
    restoreButton();
    updateControls();
  }
}

export function init() {
  for (const id of ["detectorType", "detectorMode", "detectorThresholdInput", "detectorTimeoutInput"]) {
    $(id).addEventListener("input", () => { dirty = true; updateControls(); });
    $(id).addEventListener("change", () => { dirty = true; updateControls(); });
  }
  $("applyDetectorConfig").addEventListener("click", apply);
  $("reloadDetectorConfig").addEventListener("click", load);
  $("resetDetectorConfig").addEventListener("click", () => {
    dirty = false;
    renderSnapshot();
    text("detectorConfigMessage", "已恢复当前配置值。");
  });
}

export function onShow() {
  load();
}

export function onState() {
  updateControls();
}
