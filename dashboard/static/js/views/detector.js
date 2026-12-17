/**
 * 文件：dashboard/static/js/views/detector.js
 * 职责：检测器配置页面（路由 id = "detector"）的视图逻辑。
 *
 * 页面负责：
 *  1. 读取并展示当前检测器运行状态：网关是否在线、配置是否已保存、检测器类型/模式/阈值/
 *     模型超时、各靶场网关的在线情况、模型服务健康信息；
 *  2. 管理模型配置清单（model_profiles）：选择配置时自动带入其默认超时、展示本地进程或外部
 *     服务运行状态；支持重新读取模型清单；
 *  3. 编辑并校验检测器配置表单（类型 rules/model、网关模式 observe/block、阈值 0~1、
 *     模型超时 0.1~60 秒），提交 POST /api/detector/config 让所有检测网关按新配置重载；
 *  4. 对选中模型配置发起接口连通性/推理探测（POST /api/detector/config/check），
 *     未通过测试的新配置禁止应用；
 *  5. 启动/停止本地模型进程（POST /api/detector/models/{id}/runtime/{start|stop}），
 *     并在实验运行期间锁定所有会中断流量的操作。
 *
 * 后端 API 汇总：
 *  - GET  /api/detector/config                读取配置快照（settings/active/model_service/gateways/model_profiles）
 *  - POST /api/detector/config                保存配置并重启所有检测网关
 *  - POST /api/detector/config/check          测试指定模型配置的推理接口
 *  - POST /api/detector/models/{id}/runtime/{start|stop}  启停本地模型服务进程
 *  - GET  /api/detector/models                重新读取模型配置清单文件
 */
import { api } from "../core/api.js";
import { $, badge, buttonBusy, el, text } from "../core/dom.js";
import { getState, refresh } from "../core/store.js";
import { toast } from "../core/toast.js";

/**
 * 视图唯一标识，供路由与菜单匹配。
 * @type {string}
 */
export const id = "detector";

/**
 * 最近一次 GET /api/detector/config 返回的配置快照；为 null 表示尚未成功加载。
 * 字段：settings（已保存配置）、active（网关当前生效配置，离线时为 null）、
 * saved、model_service、gateways、model_profiles、model_profiles_path、default_profile。
 * @type {object|null}
 */
let snapshot = null;
/** 是否正在读取配置快照（防止 load 重入并用于禁用按钮）。 */
let loading = false;
/** 是否正在提交保存配置并重启网关（apply 进行中）。 */
let applying = false;
/** 是否正在执行模型接口测试（checkModel 进行中）。 */
let checkingModel = false;
/**
 * 模型进程启停操作进行中的动作名（"start" / "stop"）；空字符串表示空闲。
 * 非空时会禁用所有相关控件。
 */
let runtimeBusy = "";
/**
 * 表单是否存在未保存的修改。为真时 renderSnapshot 不会用服务端值覆盖输入框，
 * 且选择模型类型应用配置前必须通过接口测试。
 */
let dirty = false;
/**
 * 最近一次模型接口测试结果对象（{ ready, message, inference, health }）；
 * 为 null 表示当前测试被重置（例如重新加载或切换了模型配置）。
 * @type {object|null}
 */
let modelCheck = null;
/**
 * modelCheck 对应的模型配置 ID；只有与当前选中配置一致时才视为“已测试通过”，
 * 切换配置时会被清空，防止拿 A 配置的测试结果给 B 配置放行。
 */
let modelCheckId = "";

/**
 * 已知靶场 ID 到显示名的兜底映射；store 中的 lab.name 优先级更高，仍未命中则直接显示 ID。
 */
const labNames = { "sqli-labs": "SQLi-Labs", dvna: "DVNA", dvwa: "DVWA", "juice-shop": "OWASP Juice Shop", bwapp: "bWAPP", vulnado: "OWASP Vulnado" };

/**
 * 渲染各靶场网关的在线状态卡片（#detectorGatewayStatuses）。
 * @param {Object<string, object>} [gateways={}] 后端返回的网关状态映射，键为靶场 ID，
 *   值可含 ok、detector、mode 字段。
 * @returns {void}
 * 边界条件：后端未返回任何网关时退回遍历 labNames 的已知靶场列表；优先使用 store 中
 * labs[].name 作为展示名。
 * 副作用：整体替换 #detectorGatewayStatuses 的子节点。
 */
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
    // 在线时显示“检测器类型 · 网关模式”，离线（ok 为假）统一显示“离线”。
    const active = status.ok
      ? `${status.detector || "未知"} · ${status.mode || "未知"}`
      : "离线";
    card.append(el("span", active));
    return card;
  }));
}

/**
 * 根据 snapshot 全量渲染检测器配置页面的各个区域，包括状态徽标、当前生效配置摘要、
 * 网关卡片、模型服务健康信息、模型配置下拉框、运行时状态、接口测试结果以及（在未修改时）
 * 表单字段值，最后刷新控件可用状态。
 * @returns {void}
 * 边界条件：snapshot 为空时直接返回；settings 优先取 snapshot.settings，缺失时退回 snapshot.active；
 *   dirty 为真时不覆盖用户正在编辑的表单和模型下拉框，避免轮询/状态刷新吞掉编辑内容。
 * 副作用：读取 store 中的 labs 信息并修改大量 DOM 节点。
 */
function renderSnapshot() {
  if (!snapshot) return;
  const settings = snapshot.settings || snapshot.active || {};
  const active = snapshot.active;
  const model = snapshot.model_service || {};
  // 顶部两个状态徽标：网关是否在线、当前展示的是已保存配置还是运行时临时配置。
  badge("detectorStatusTag", active ? "网关在线" : "网关离线", active ? "ok" : "bad");
  badge("detectorSavedTag", snapshot.saved ? "配置已保存" : "运行时配置", snapshot.saved ? "ok" : "");

  // 当前生效配置摘要键值对：未知检测器/模式时给出明确的中文兜底文案。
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

  // 模型服务健康块：ready 为真展示版本/编码器/设备/特征维度与地址，否则展示未就绪原因。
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
  // 模型配置下拉框：当前选中项取自已保存配置 model_id，缺失时用默认配置兜底。
  renderProfiles(snapshot.model_profiles || [], settings.model_id || snapshot.default_profile || "");
  text("detectorProfilesSource", snapshot.model_profiles_path || "");
  if (!dirty) {
    $("detectorModelProfile").value = settings.model_id || "";
  }
  renderRuntimeStatus();
  renderModelCheck();

  // 仅在用户没有未保存修改时，才用服务端配置值回填表单，避免编辑被状态刷新覆盖。
  if (!dirty) {
    $("detectorType").value = settings.detector || "rules";
    $("detectorMode").value = settings.mode || "block";
    $("detectorThresholdInput").value = Number(settings.threshold ?? 0.5).toFixed(2);
    $("detectorTimeoutInput").value = Number(settings.model_timeout_s ?? 3).toFixed(1);
  }
  updateControls();
}

/**
 * 渲染模型配置下拉框（#detectorModelProfile）的选项列表并恢复选中项。
 * @param {Array<object>} [profiles=[]] 模型配置清单，每项含 id 与 name。
 * @param {string} [selectedId=""] 需要选中的配置 ID。
 * @returns {void}
 * 边界条件：
 *  - selectedId 不在清单中时，在最前面插入一个禁用的“清单缺少此配置”占位项并保持选中，
 *    让用户能看到当前配置已失效而不是被静默替换；
 *  - 清单为空时插入一个禁用的“模型清单为空”占位项；
 *  - 未指定 selectedId 但清单非空时默认选中第一项。
 */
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

/**
 * 获取当前下拉框选中的模型配置对象。
 * @returns {object|null} 在 snapshot.model_profiles 中查找到的配置项；未找到或无快照时为 null。
 */
function selectedProfile() {
  const id = $("detectorModelProfile").value;
  return (snapshot?.model_profiles || []).find(profile => profile.id === id) || null;
}

/**
 * 渲染选中模型配置的运行时状态文案（#detectorRuntimeStatus）。
 * @returns {void}
 * runtime.kind === "command" 表示由本机进程托管：running 为真显示 PID，否则显示未运行；
 * 其他类型（如外部服务）统一显示“外部服务”。未选中配置时清空文案。
 */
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

/**
 * 统一计算并设置页面上所有交互控件的 disabled 状态。
 * @returns {void}
 * 规则：
 *  - blocked = 正在加载/应用/测试模型/启停模型进程，任一忙碌时禁用大部分按钮；
 *  - 实验运行中（store.running）禁止应用配置与启停模型服务，避免重启网关中断在途请求；
 *  - 应用按钮额外要求：已有快照；若选择模型检测器且存在未保存修改，则必须已对“当前选中配置”
 *    测试通过（modelCheck.ready 且 modelCheckId 与选中 ID 一致）；
 *  - 阈值/超时输入仅在模型检测器下可编辑；
 *  - 启动/停止模型服务仅对 command 类型运行时可用，且分别要求当前未运行/正在运行。
 * 副作用：若实验运行中，会在 #detectorConfigMessage 显示锁定原因提示。
 */
function updateControls() {
  const running = Boolean(getState()?.running);
  const blocked = loading || applying || checkingModel || Boolean(runtimeBusy);
  const modelSelected = $("detectorType").value === "model";
  const profile = selectedProfile();
  const runtime = profile?.runtime || {};
  const runtimeState = profile?.runtime_state || {};
  const commandRuntime = runtime.kind === "command";
  // 只有针对当前选中配置且测试通过的 modelCheck 才被认为有效。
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
  // 实验运行期间额外提示锁定原因，说明为何部分按钮不可点击。
  if (running) text("detectorConfigMessage", "实验运行中。为避免中断请求，当前不能重启检测网关或启停模型服务。");
}

/**
 * 渲染模型接口测试结果区域（#detectorModelCheck）。
 * @returns {void}
 * 状态分支：
 *  - checkingModel 为真：显示加载中文案并附加 loading-message 类；
 *  - modelCheck 为空：提示“尚未运行接口测试”；
 *  - 有结果：附加 is-ready / is-error 类，展示 ready 状态与 message，并可选展示
 *    探测推理结果（标签、分数、模型版本、延迟）以及健康检查元信息（编码器/设备/特征维度）。
 */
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
    // 后端探测返回的标签 sqli 对应 SQLi，其余（通常为 benign）统一展示为“正常”。
    const verdict = label === "sqli" ? "SQLi" : "正常";
    host.append(el("span", [model_version, `探测判定 ${verdict} · ${Number(score).toFixed(3)}`, `${latency_ms} ms`].filter(Boolean).join(" · ")));
  }
  if (modelCheck.health) {
    const meta = [modelCheck.health.encoder, modelCheck.health.device,
      modelCheck.health.feature_dimensions ? `${modelCheck.health.feature_dimensions} 维` : ""].filter(Boolean).join(" · ");
    if (meta) host.append(el("span", meta));
  }
}

/**
 * 从后端读取检测器配置快照并渲染整个页面。
 * @returns {Promise<void>} 不抛出异常；失败时展示错误文案并弹出 toast，保留旧 snapshot。
 * 后端 API：GET /api/detector/config（超时 10 秒）。
 * 副作用/并发控制：loading 为真时直接返回防止重入；加载开始时清空上一次的模型测试结果
 * （modelCheck/modelCheckId），结束时解除忙碌状态并调用 updateControls。
 */
async function load() {
  if (loading) return;
  loading = true;
  // 配置可能已变化，旧的接口测试结果不再可信，必须清空并要求重新测试。
  modelCheck = null;
  modelCheckId = "";
  text("detectorConfigMessage", "正在读取网关配置…");
  $("detectorConfigMessage").classList.add("loading-message");
  const restoreButton = buttonBusy($("reloadDetectorConfig"), "读取中…");
  updateControls();
  try {
    snapshot = await api("/api/detector/config", { signal: AbortSignal.timeout(10000) });
    // 从服务端重新加载后表单与快照一致，清除未保存标记。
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

/**
 * 校验表单并提交检测器配置保存，后端会保存配置并重启所有检测网关。
 * @returns {Promise<void>}
 * 校验规则（任一不通过会聚焦对应控件并中止提交）：
 *  - 阈值必须是 0~1 之间的有限数字；
 *  - 模型超时必须是 0.1~60 秒之间的有限数字；
 *  - 选择模型检测器时必须选中了有效的模型配置；
 *  - 选择模型检测器且存在未保存修改时，必须已对当前选中配置完成并通过接口测试。
 * 后端 API：POST /api/detector/config，请求体 { detector, mode, threshold, model_timeout_s, model_id }，
 * 超时 90 秒（需等待所有网关重启）。
 * 成功后刷新 store（refresh）以同步页面其他区域的网关状态；失败时会 await load() 重新同步服务端状态。
 */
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
  // 只有存在未保存的新修改时才强制要求先测试；直接应用已有配置不重复卡控。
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
    // 通知全局 store 重新拉取状态，让侧边栏/其他视图看到最新的网关配置。
    refresh();
  } catch (cause) {
    $("detectorConfigMessage").classList.add("text-error");
    text("detectorConfigMessage", "应用失败 · " + cause.message);
    toast("检测器配置应用失败 · " + cause.message);
    // 应用失败后重新读取服务端快照，确保界面不残留部分成功或过期状态。
    await load();
  } finally {
    applying = false;
    $("detectorConfigMessage").classList.remove("loading-message");
    restoreButton();
    updateControls();
  }
}

/**
 * 调用后端对当前选中的模型配置做接口连通性与推理探测。
 * @returns {Promise<void>}
 * 后端 API：POST /api/detector/config/check，请求体 { model_id }，超时 20 秒。
 * 结果处理：
 *  - 未选中有效配置时直接写入失败结果并聚焦下拉框，不请求后端；
 *  - 成功时保存 result 到 modelCheck；仅当 result.ready 为真时才记录 modelCheckId，
 *    使 updateControls 能为本配置放行“应用”按钮；
 *  - 请求异常时同样写入 ready=false 的结果，保持 UI 状态一致。
 * 副作用：整个过程 checkingModel 为真，相关控件禁用；结束后重新渲染测试结果与控件状态。
 */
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
  // 测试开始前先清空旧结果，防止界面继续显示上一次的通过状态。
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
    // 只有通过测试才绑定配置 ID；未通过时保持空串，应用按钮仍被禁用。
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

/**
 * 启动或停止选中模型配置对应的本地模型服务进程。
 * @param {"start"|"stop"} action 操作类型。
 * @returns {Promise<void>}
 * 后端 API：POST /api/detector/models/{profile.id}/runtime/{action}，超时 240 秒
 * （启动可能需要加载模型并等待健康检查通过）。
 * 结果处理：
 *  - 若返回 runtime 状态，回写到当前 profile.runtime_state 以便按钮立即切换；
 *  - 若该配置正是当前生效的 model_id 且返回了 model_service，则同步刷新快照中的健康信息；
 *  - start：以 outcome.ready 判定成功；
 *  - stop：后端不会抛出错误时，通过 outcome.message 是否以“停止”/“进程”开头判断失败，
 *    其余视为停止成功；
 *  - 最后统一调用 renderSnapshot 刷新界面，并在 #detectorConfigMessage 与 toast 反馈结果。
 */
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
    // 将最新的进程运行状态写回当前配置对象，renderSnapshot 会据此更新运行中/未运行文案与按钮。
    if (result.runtime) profile.runtime_state = result.runtime;
    // 仅当操作的正是当前生效配置时，才用返回的健康信息更新快照，避免影响其他配置的展示。
    if (snapshot?.settings?.model_id === profile.id && result.model_service) {
      snapshot.model_service = result.model_service;
    }
    if (starting) {
      ok = Boolean(outcome.ready);
      message = ok ? "模型服务已启动并就绪。" : (outcome.message || "模型服务未能就绪。");
    } else {
      // 停止接口以 HTTP 200 返回、通过文案表示失败，这里按前缀识别失败情况。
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

/**
 * 重新从后端读取模型配置清单文件并更新下拉框，保留当前选中的配置 ID。
 * @returns {Promise<void>}
 * 后端 API：GET /api/detector/models（超时 10 秒），返回 profiles、source（清单文件路径）、
 * selected_id（后端推荐的当前配置 ID）。
 * 副作用：成功后更新 snapshot.model_profiles / model_profiles_path，清空接口测试结果
 * （清单可能已变化），重新渲染配置下拉框、来源路径、运行时状态与测试结果。
 */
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
    // 清单重读后原测试结果可能对应旧配置，必须失效。
    modelCheck = null;
    modelCheckId = "";
    // 优先保留用户当前选中的 ID，其次采用后端推荐 selected_id；都没有时由 renderProfiles 默认选第一项。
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

/**
 * 视图初始化：为配置表单控件绑定 dirty 跟踪与事件，为各操作按钮绑定点击处理。
 * 由前端路由/入口在启动时调用一次。
 * @returns {void}
 * 表单控件同时监听 input 与 change：input 覆盖文本/数字输入，change 覆盖下拉选择。
 * 切换模型配置下拉框时会清空测试结果、带入该配置的默认 timeout_s，并刷新运行时状态。
 * 重置按钮不请求后端，仅丢弃本地未保存修改并重新按当前 snapshot 渲染表单。
 */
export function init() {
  for (const id of ["detectorType", "detectorMode", "detectorThresholdInput", "detectorTimeoutInput", "detectorModelProfile"]) {
    // 任一表单字段被修改即标记 dirty；模型配置切换还有额外联动逻辑。
    const markDirty = () => {
      dirty = true;
      if (id === "detectorModelProfile") {
        // 切换配置后旧的接口测试结果不再对应当前配置。
        modelCheck = null;
        modelCheckId = "";
        const profile = selectedProfile();
        // 配置自带默认超时（秒）时自动填入超时输入框，减少手工输入。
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
    // 复位仅针对本地表单：清除 dirty 后 renderSnapshot 会用快照值回填所有输入框。
    dirty = false;
    renderSnapshot();
    text("detectorConfigMessage", "已恢复当前配置值。");
  });
}

/**
 * 路由进入检测器页面时调用：主动拉取最新的检测器配置快照。
 * @returns {void}
 */
export function onShow() {
  load();
}

/**
 * 全局 store 状态变化时调用：只重新计算控件禁用状态（尤其是实验 running 变化导致的操作锁定），
 * 不重新请求后端。
 * @returns {void}
 */
export function onState() {
  updateControls();
}
