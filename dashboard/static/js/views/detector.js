import { api } from "../core/api.js";
import { $, badge, buttonBusy, el, text } from "../core/dom.js";
import { getState, refresh } from "../core/store.js";
import { toast } from "../core/toast.js";

export const id = "detector";

let snapshot = null;
let loading = false;
let applying = false;
let checkingModel = false;
let runtimeBusy = "";
let dirty = false;
let modelCheck = null;
let modelCheckId = "";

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
    ["检测器", active?.detector === "model" ? "模型检测器" : active?.detector === "rules" ? "Rules v0" : "未连接"],
    ["模型配置", active?.model_id || "—"],
    ["模型服务地址", active?.model_url || "—"],
    ["网关模式", active?.mode === "observe" ? "观察 · 放行" : active?.mode === "block" ? "阻断 · 403" : "未知"],
    ["阈值", Number.isFinite(active?.threshold) ? Number(active.threshold).toFixed(2) : "—"],
    ["模型超时", Number.isFinite(active?.model_timeout_s) ? `${Number(active.model_timeout_s).toFixed(1)} 秒` : "—"],
  ];
  $("detectorActiveStatus").replaceChildren(...rows.flatMap(([label, value]) => [el("dt", label), el("dd", value)]));
  renderGateways(snapshot.gateways);

  const modelHealth = $("detectorModelHealth");
  const modelUrl = model.url || settings.model_url || "";
  if (model.ready) {
    modelHealth.replaceChildren(
      el("strong", "健康检查通过"),
      el("span", [model.model_version, model.encoder, model.device,
        model.feature_dimensions ? `${model.feature_dimensions} 维` : ""].filter(Boolean).join(" · ")),
      el("span", modelUrl),
    );
  } else {
    modelHealth.replaceChildren(
      el("strong", "模型服务未就绪"),
      el("span", model.message || modelUrl),
    );
  }
  renderProfiles(snapshot.model_profiles || [], settings.model_id || snapshot.default_profile || "");
  text("detectorProfilesSource", snapshot.model_profiles_path || "");
  if (!dirty) {
    $("detectorModelProfile").value = settings.model_id || "";
  }
  renderRuntimeStatus();
  renderModelCheck();

  if (!dirty) {
    $("detectorType").value = settings.detector || "rules";
    $("detectorMode").value = settings.mode || "block";
    $("detectorThresholdInput").value = Number(settings.threshold ?? 0.5).toFixed(2);
    $("detectorTimeoutInput").value = Number(settings.model_timeout_s ?? 3).toFixed(1);
  }
  updateControls();
}

function renderProfiles(profiles = [], selectedId = "") {
  const select = $("detectorModelProfile");
  const options = profiles.map(profile => {
    const option = el("option", profile.name || profile.id);
    option.value = profile.id;
    return option;
  });
  if (selectedId && !profiles.some(profile => profile.id === selectedId)) {
    const missing = el("option", `清单缺少此配置 · ${selectedId}`);
    missing.value = selectedId;
    missing.disabled = true;
    options.unshift(missing);
  }
  if (!options.length) {
    const empty = el("option", "模型清单为空");
    empty.value = "";
    empty.disabled = true;
    options.push(empty);
  }
  select.replaceChildren(...options);
  if (selectedId) select.value = selectedId;
  else if (profiles.length) select.value = profiles[0].id;
}

function selectedProfile() {
  const id = $("detectorModelProfile").value;
  return (snapshot?.model_profiles || []).find(profile => profile.id === id) || null;
}

function renderRuntimeStatus() {
  const profile = selectedProfile();
  if (!profile) {
    text("detectorRuntimeStatus", "");
    return;
  }
  const runtime = profile.runtime || {};
  const state = profile.runtime_state || {};
  if (runtime.kind === "command") {
    text("detectorRuntimeStatus", state.running
      ? `本地进程运行中 · PID ${state.pid || "—"}`
      : "本地进程未运行");
  } else {
    text("detectorRuntimeStatus", "外部服务");
  }
}

function updateControls() {
  const running = Boolean(getState()?.running);
  const blocked = loading || applying || checkingModel || Boolean(runtimeBusy);
  const modelSelected = $("detectorType").value === "model";
  const profile = selectedProfile();
  const runtime = profile?.runtime || {};
  const runtimeState = profile?.runtime_state || {};
  const commandRuntime = runtime.kind === "command";
  const checkedCurrentProfile = modelCheck?.ready && modelCheckId === profile?.id;
  $("applyDetectorConfig").disabled = blocked || running || !snapshot || (dirty && modelSelected && (!profile || !checkedCurrentProfile));
  $("reloadDetectorConfig").disabled = blocked;
  $("reloadDetectorProfiles").disabled = blocked;
  $("testDetectorModel").disabled = blocked || running;
  $("startDetectorModel").disabled = blocked || running || !profile || !commandRuntime || Boolean(runtimeState.running);
  $("stopDetectorModel").disabled = blocked || running || !profile || !commandRuntime || !runtimeState.running;
  $("detectorType").disabled = blocked || running;
  $("detectorMode").disabled = blocked || running;
  $("detectorThresholdInput").disabled = blocked || running || !modelSelected;
  $("detectorTimeoutInput").disabled = blocked || running || !modelSelected;
  $("detectorModelProfile").disabled = blocked || running;
  $("resetDetectorConfig").disabled = blocked;
  if (running) text("detectorConfigMessage", "实验运行中。为避免中断请求，当前不能重启检测网关或启停模型服务。");
}

function renderModelCheck() {
  const host = $("detectorModelCheck");
  host.classList.remove("is-ready", "is-error", "loading-message");
  if (checkingModel) {
    host.classList.add("loading-message");
    host.replaceChildren(el("strong", "正在检查模型服务…"));
    return;
  }
  if (!modelCheck) {
    host.replaceChildren(el("span", "尚未运行接口测试。"));
    return;
  }
  host.classList.add(modelCheck.ready ? "is-ready" : "is-error");
  host.replaceChildren(
    el("strong", modelCheck.ready ? "推理接口可用" : "接口检查未通过"),
    el("span", modelCheck.message || "未收到检查结果。"),
  );
  if (modelCheck.inference) {
    const { label, score, model_version, latency_ms } = modelCheck.inference;
    const verdict = label === "sqli" ? "SQLi" : "正常";
    host.append(el("span", [model_version, `探测判定 ${verdict} · ${Number(score).toFixed(3)}`, `${latency_ms} ms`].filter(Boolean).join(" · ")));
  }
  if (modelCheck.health) {
    const meta = [modelCheck.health.encoder, modelCheck.health.device,
      modelCheck.health.feature_dimensions ? `${modelCheck.health.feature_dimensions} 维` : ""].filter(Boolean).join(" · ");
    if (meta) host.append(el("span", meta));
  }
}

async function load() {
  if (loading) return;
  loading = true;
  modelCheck = null;
  modelCheckId = "";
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
  const modelId = $("detectorModelProfile").value;
  if ($("detectorType").value === "model" && !selectedProfile()) {
    text("detectorConfigMessage", "请先选择有效的模型配置。");
    $("detectorModelProfile").focus();
    return;
  }
  if ($("detectorType").value === "model" && dirty
      && !(modelCheck?.ready && modelCheckId === modelId)) {
    text("detectorConfigMessage", "请先测试当前选中的模型配置。");
    $("testDetectorModel").focus();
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
        model_id: modelId,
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

async function checkModel() {
  if (checkingModel || applying || loading) return;
  const modelId = $("detectorModelProfile").value;
  const profile = selectedProfile();
  if (!profile) {
    modelCheck = { ready: false, message: "请先选择有效的模型配置。" };
    modelCheckId = "";
    renderModelCheck();
    updateControls();
    $("detectorModelProfile").focus();
    return;
  }
  checkingModel = true;
  modelCheck = null;
  modelCheckId = "";
  renderModelCheck();
  const restoreButton = buttonBusy($("testDetectorModel"), "测试中…");
  updateControls();
  try {
    const result = await api("/api/detector/config/check", {
      method: "POST",
      body: JSON.stringify({ model_id: modelId }),
      signal: AbortSignal.timeout(20000),
    });
    modelCheck = result;
    modelCheckId = result.ready ? modelId : "";
    renderModelCheck();
    if (result.ready) toast("模型推理接口测试通过", true);
  } catch (cause) {
    modelCheck = { ready: false, message: cause.message || "模型接口检查失败。" };
    modelCheckId = "";
    renderModelCheck();
  } finally {
    checkingModel = false;
    restoreButton();
    renderModelCheck();
    updateControls();
  }
}

async function controlModelRuntime(action) {
  if (runtimeBusy || applying || loading || checkingModel) return;
  const profile = selectedProfile();
  if (!profile) return;
  const starting = action === "start";
  const button = starting ? $("startDetectorModel") : $("stopDetectorModel");
  runtimeBusy = action;
  const restoreButton = buttonBusy(button, starting ? "启动中…" : "停止中…");
  text("detectorRuntimeStatus", starting
    ? "正在启动模型进程并等待健康检查通过，最长可能需要几分钟…"
    : "正在停止模型进程…");
  updateControls();
  let ok = false;
  let message = "";
  try {
    const result = await api("/api/detector/models/" + encodeURIComponent(profile.id) +
      "/runtime/" + action, { method: "POST", signal: AbortSignal.timeout(240000) });
    const outcome = result.outcome || {};
    if (result.runtime) profile.runtime_state = result.runtime;
    if (snapshot?.settings?.model_id === profile.id && result.model_service) {
      snapshot.model_service = result.model_service;
    }
    if (starting) {
      ok = Boolean(outcome.ready);
      message = ok ? "模型服务已启动并就绪。" : (outcome.message || "模型服务未能就绪。");
    } else {
      const failed = (outcome.message || "").startsWith("停止") || (outcome.message || "").startsWith("进程");
      ok = !failed;
      message = outcome.message || "模型服务已停止。";
    }
  } catch (cause) {
    message = cause.message || (starting ? "启动失败" : "停止失败");
  } finally {
    runtimeBusy = "";
    restoreButton();
    if (ok) {
      $("detectorConfigMessage").classList.remove("text-error");
      text("detectorConfigMessage", message);
      toast(message, true);
    } else {
      $("detectorConfigMessage").classList.add("text-error");
      text("detectorConfigMessage", (starting ? "启动失败 · " : "停止失败 · ") + message);
      toast((starting ? "模型服务启动失败 · " : "模型服务停止失败 · ") + message);
    }
    renderSnapshot();
  }
}

async function reloadProfiles() {
  if (loading || applying || checkingModel) return;
  const selectedId = $("detectorModelProfile").value;
  const restoreButton = buttonBusy($("reloadDetectorProfiles"), "读取中…");
  $("reloadDetectorProfiles").disabled = true;
  try {
    const result = await api("/api/detector/models", { signal: AbortSignal.timeout(10000) });
    if (snapshot) {
      snapshot.model_profiles = result.profiles || [];
      snapshot.model_profiles_path = result.source || "";
    }
    modelCheck = null;
    modelCheckId = "";
    renderProfiles(result.profiles || [], selectedId || result.selected_id || "");
    text("detectorProfilesSource", result.source || "");
    renderRuntimeStatus();
    renderModelCheck();
    updateControls();
    text("detectorConfigMessage", "模型配置已重读。");
  } catch (cause) {
    text("detectorConfigMessage", "重读失败 · " + cause.message);
    $("detectorConfigMessage").classList.add("text-error");
  } finally {
    restoreButton();
    updateControls();
  }
}

export function init() {
  for (const id of ["detectorType", "detectorMode", "detectorThresholdInput", "detectorTimeoutInput", "detectorModelProfile"]) {
    const markDirty = () => {
      dirty = true;
      if (id === "detectorModelProfile") {
        modelCheck = null;
        modelCheckId = "";
        const profile = selectedProfile();
        if (profile && Number.isFinite(Number(profile.timeout_s))) {
          $("detectorTimeoutInput").value = Number(profile.timeout_s).toFixed(1);
        }
        renderRuntimeStatus();
        renderModelCheck();
      }
      updateControls();
    };
    $(id).addEventListener("input", markDirty);
    $(id).addEventListener("change", markDirty);
  }
  $("applyDetectorConfig").addEventListener("click", apply);
  $("testDetectorModel").addEventListener("click", checkModel);
  $("startDetectorModel").addEventListener("click", () => controlModelRuntime("start"));
  $("stopDetectorModel").addEventListener("click", () => controlModelRuntime("stop"));
  $("reloadDetectorConfig").addEventListener("click", load);
  $("reloadDetectorProfiles").addEventListener("click", reloadProfiles);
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
