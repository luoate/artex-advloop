/**
 * 文件：dashboard/static/js/views/detector.js
 * 职责：检测器配置页面（路由 id = "detector"）的视图逻辑。
 *
 * 页面负责：
 *  1. 读取并展示当前检测器运行状态：网关是否在线、配置是否已保存、检测器类型/模式/阈值、
 *     模型超时、各靶场网关的在线情况、模型服务健康信息；
 *  2. 管理 HTTP 检测服务清单（model_profiles）：选择服务、展示健康状态；
 *     支持重新读取服务清单；
 *  3. 编辑并校验检测器配置表单（类型 rules/model、网关模式 observe/block、阈值 0~1），
 *     提交 POST /api/detector/config 让所有检测网关按新配置重载；
 *  4. 对选中模型配置发起接口连通性/推理探测（POST /api/detector/config/check），
 *     未通过测试的新配置禁止应用；
 *  5. 测试选中服务的健康检查与推理接口是否可用。
 *
 * 后端 API 汇总：
 *  - GET  /api/detector/config                读取配置快照（settings/active/model_service/gateways/model_profiles）
 *  - POST /api/detector/config                保存配置并由网关热加载生效
 *  - POST /api/detector/config/check          测试指定模型配置的推理接口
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
/** 是否正在提交保存配置（apply 进行中）。 */
let applying = false;
/** 是否正在执行模型接口测试（checkModel 进行中）。 */
let checkingModel = false;
/** 是否正在新增/保存/删除 HTTP 检测服务。 */
let serviceBusy = false;
/** 用户是否正在编辑服务地址/名称输入框，为真时状态刷新不覆盖输入。 */
let serviceEditing = false;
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
 * 按模型配置 ID 从快照中解析配置名称；未匹配时返回空串。
 * @param {string} modelId 模型配置 ID。
 * @returns {string} 配置名称。
 */
function detectorProfileName(modelId) {
  const profile = (snapshot?.model_profiles || []).find(item => item.id === modelId);
  return profile?.name || "";
}

/**
 * 把网关状态中的检测器类型转为展示名称：模型检测器优先显示配置名称，
 * 规则检测器显示 Rules v0。
 * @param {object} status 网关健康状态。
 * @returns {string} 检测器展示名称。
 */
function detectorDisplayName(status) {
  if (status?.detector === "model") {
    return detectorProfileName(status.model_id) || status.model_id || "模型检测器";
  }
  if (status?.detector === "rules") return "Rules v0";
  return status?.detector || "未知";
}

/**
 * 渲染各靶场网关的在线状态卡片（#detectorGatewayStatuses）。
 * @param {Object<string, object>} [gateways={}] 后端返回的网关状态映射，键为靶场 ID，
 *   值可含 ok、detector、mode 字段。
 * @returns {void}
 * 边界条件：后端未返回任何网关时退回遍历 labNames 的已知靶场列表；优先使用 store 中
 * lab_catalog[].name 作为展示名。
 * 副作用：整体替换 #detectorGatewayStatuses 的子节点。
 */
function renderGateways(gateways = {}) {
  const host = $("detectorGatewayStatuses");
  const state = getState() || {};
  const names = {};
  for (const lab of state.lab_catalog || []) names[lab.lab_id] = lab.name || lab.lab_id;
  const ids = Object.keys(gateways).length ? Object.keys(gateways) : Object.keys(names);
  host.replaceChildren(...ids.map((id) => {
    const status = gateways[id] || {};
    const card = el("div", null, "detector-gateway");
    card.append(el("strong", names[id] || id));
    // 在线时显示“检测器名称 · 网关模式”，离线（ok 为假）统一显示“离线”。
    const active = status.ok
      ? `${detectorDisplayName(status)} · ${status.mode || "未知"}`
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
 * 副作用：读取 store 中的 lab_catalog 信息并修改大量 DOM 节点。
 */
function renderSnapshot() {
  if (!snapshot) return;
  const typeIds = (getState()?.attack_types || []).map((item) => item.id).filter(Boolean);
  if (typeIds.length) {
    const current = $("detectorServiceAttackTypes");
    if (current) current.placeholder = typeIds.slice(0, 2).join(",");
    const fresh = $("newDetectorServiceAttackTypes");
    if (fresh) fresh.placeholder = `攻击类型 ID（可选，如 ${typeIds[0]}）`;
  }
  const settings = snapshot.settings || snapshot.active || {};
  const active = snapshot.active;
  const model = snapshot.model_service || {};
  // 顶部两个状态徽标：网关是否在线、当前展示的是已保存配置还是运行时临时配置。
  badge("detectorStatusTag", active ? "网关在线" : "网关离线", active ? "ok" : "bad");
  badge("detectorSavedTag", snapshot.saved ? "配置已保存" : "运行时配置", snapshot.saved ? "ok" : "");

  // 当前生效配置摘要键值对：模型检测器展示配置名称（linersvc 等），不再只显示内部配置 ID。
  const activeProfileName = detectorProfileName(active?.model_id) || active?.model_id || "";
  const rows = [
    ["检测器", active?.detector === "model"
      ? (activeProfileName ? `模型检测器 · ${activeProfileName}` : "模型检测器")
      : active?.detector === "rules" ? "Rules v0" : "未连接"],
    ["模型配置", activeProfileName || "—"],
    ["模型服务地址", active?.model_url || "—"],
    ["网关模式", active?.mode === "observe" ? "观察 · 放行" : active?.mode === "block" ? "阻断 · 403" : "未知"],
    ["阈值", Number.isFinite(active?.threshold) ? Number(active.threshold).toFixed(2) : "—"],
    ["模型超时", Number.isFinite(active?.model_timeout_s) ? `${Number(active.model_timeout_s).toFixed(1)} 秒` : "—"],
  ];
  $("detectorActiveStatus").replaceChildren(...rows.flatMap(([label, value]) => [el("dt", label), el("dd", value)]));
  renderGateways(snapshot.gateways);

  // 模型配置下拉框：当前选中项取自已保存配置 model_id，缺失时用默认配置兜底。
  renderProfiles(snapshot.model_profiles || [], settings.model_id || snapshot.default_profile || "");
  text("detectorProfilesSource", snapshot.model_profiles_path || "");
  if (!dirty) {
    $("detectorModelProfile").value = settings.model_id || "";
  }
  // 模型服务健康块：仅当选中的服务与当前保存配置一致时展示探测结果，否则提示尚未测试。
  const selected = selectedProfile();
  const desiredId = settings.model_id || snapshot.default_profile || "";
  const matchesSelected = Boolean(selected) && selected.id === desiredId;
  const modelHealth = $("detectorModelHealth");
  const modelUrl = model.url || settings.model_url || "";
  if (model.ready && matchesSelected) {
    const meta = model.metadata || {};
    modelHealth.replaceChildren(
      el("strong", "健康检查通过"),
      el("span", [model.service_name, model.model_version, meta.encoder, meta.device,
        meta.feature_dimensions ? `${meta.feature_dimensions} 维` : ""].filter(Boolean).join(" · ")),
      el("span", modelUrl),
    );
  } else if (selected && !matchesSelected) {
    modelHealth.replaceChildren(
      el("strong", "尚未测试当前服务"),
      el("span", selected.base_url || ""),
    );
  } else {
    modelHealth.replaceChildren(
      el("strong", "模型服务未就绪"),
      el("span", model.message || modelUrl),
    );
  }
  renderSelectedService();
  renderModelCheck();

  // 仅在用户没有未保存修改时，才用服务端配置值回填表单，避免编辑被状态刷新覆盖。
  if (!dirty) {
    $("detectorType").value = settings.detector || "rules";
    $("detectorMode").value = settings.mode || "block";
    $("detectorThresholdInput").value = Number(settings.threshold ?? 0.5).toFixed(2);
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
 * 将选中服务的基础地址与名称回填到输入框；用户正在编辑时不覆盖输入。
 * @returns {void}
 */
function renderSelectedService() {
  if (serviceEditing) return;
  const profile = selectedProfile();
  $("detectorServiceUrl").value = profile?.base_url || "";
  $("detectorServiceName").value = profile?.name || "";
  $("detectorServiceAttackTypes").value = (profile?.attack_types || []).join(",");
}

/**
 * 解析逗号分隔的攻击类型输入。
 * @param {string} raw 输入框文本。
 * @returns {string[]} 去空白与空项后的攻击类型列表。
 */
function parseAttackTypes(raw) {
  return String(raw || "").split(",").map(item => item.trim()).filter(Boolean);
}

/**
 * 统一计算并设置页面上所有交互控件的 disabled 状态。
 * @returns {void}
 * 规则：
 *  - blocked = 正在加载/应用/测试服务/增删改服务配置，任一忙碌时禁用大部分按钮；
 *  - 应用配置与切换检测服务由网关热加载生效，运行中的实验不会被中断；
 *  - 阈值输入仅在模型检测器下可编辑；
 *  - 选中 HTTP 服务后可编辑服务地址与名称。
 */
function updateControls() {
  const blocked = loading || applying || checkingModel || serviceBusy;
  const modelSelected = $("detectorType").value === "model";
  const profile = selectedProfile();
  $("applyDetectorConfig").disabled = blocked || !snapshot;
  $("reloadDetectorConfig").disabled = blocked;
  $("reloadDetectorProfiles").disabled = blocked;
  $("testDetectorModel").disabled = blocked || !profile;
  $("detectorServiceUrl").disabled = blocked || !profile;
  $("detectorServiceName").disabled = blocked || !profile;
  $("detectorServiceAttackTypes").disabled = blocked || !profile;
  $("saveDetectorService").disabled = blocked || !profile;
  $("deleteDetectorService").disabled = blocked || !profile;
  $("newDetectorServiceUrl").disabled = blocked;
  $("newDetectorServiceName").disabled = blocked;
  $("newDetectorServiceAttackTypes").disabled = blocked;
  $("addDetectorService").disabled = blocked;
  $("detectorType").disabled = blocked;
  $("detectorMode").disabled = blocked;
  $("detectorThresholdInput").disabled = blocked || !modelSelected;
  $("detectorModelProfile").disabled = blocked;
  $("resetDetectorConfig").disabled = blocked;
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
    const { label, score, scores, model_version, latency_ms } = modelCheck.inference;
    // 攻击类型展示名来自 /api/state 元数据；benign 展示“正常”，未知标签原样展示。
    const attackMeta = (getState()?.attack_types || []).find((item) => item.id === label);
    const verdict = label === "benign" ? "正常" : (attackMeta?.display_name || label || "正常");
    const scoreText = Object.entries(scores || {})
      .map(([kind, value]) => `${kind} ${Number(value).toFixed(3)}`).join(" / ");
    host.append(el("span", [
      model_version,
      `探测判定 ${verdict} · ${Number(score).toFixed(3)}${scoreText ? `（${scoreText}）` : ""}`,
      `${latency_ms} ms`,
    ].filter(Boolean).join(" · ")));
  }
  if (modelCheck.health) {
    const extra = modelCheck.health.metadata || {};
    const meta = [modelCheck.health.service_name, extra.encoder, extra.device,
      extra.feature_dimensions ? `${extra.feature_dimensions} 维` : ""].filter(Boolean).join(" · ");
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
  serviceEditing = false;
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
 * 校验表单并提交检测器配置保存，后端会保存配置并由网关热加载生效。
 * @returns {Promise<void>}
 * 校验规则（任一不通过会聚焦对应控件并中止提交）：
 *  - 阈值必须是 0~1 之间的有限数字；
 *  - 选择模型检测器时必须选中了有效的模型配置；
 *  - 选择模型检测器且存在未保存修改时，必须已对当前选中配置完成并通过接口测试。
 * 后端 API：POST /api/detector/config，请求体 { detector, mode, threshold, model_id }，
 * 超时 60 秒（需等待在线网关确认热加载）。
 * 成功后刷新 store（refresh）以同步页面其他区域的网关状态；失败时会 await load() 重新同步服务端状态。
 */
async function apply() {
  const threshold = Number($("detectorThresholdInput").value);
  if (!Number.isFinite(threshold) || threshold < 0 || threshold > 1) {
    text("detectorConfigMessage", "阈值需在 0 到 1 之间。");
    $("detectorThresholdInput").focus();
    return;
  }
  const modelId = $("detectorModelProfile").value;
  if ($("detectorType").value === "model" && !selectedProfile()) {
    text("detectorConfigMessage", "请先选择有效的检测服务。");
    $("detectorModelProfile").focus();
    return;
  }
  applying = true;
  text("detectorConfigMessage", "正在保存配置并切换到新的检测服务…");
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
        model_id: modelId,
      }),
      signal: AbortSignal.timeout(60000),
    });
    dirty = false;
    renderSnapshot();
    $("detectorConfigMessage").classList.remove("text-error");
    text("detectorConfigMessage", "已应用；网关已热切换，无需重启。");
    toast("检测器配置已应用", true);
    // 通知全局 store 重新拉取状态，让侧边栏/其他视图看到最新的网关配置。
    refresh();
  } catch (cause) {
    const message = "应用失败 · " + cause.message;
    // 应用失败后重新读取服务端快照，确保界面不残留部分成功或过期状态。
    await load();
    $("detectorConfigMessage").classList.add("text-error");
    text("detectorConfigMessage", message);
    toast("检测器配置应用失败 · " + cause.message);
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
 * 服务新增/保存/删除后重新加载快照，并按需选回刚刚操作的服务。
 * @param {string} selectId 需要选中的服务 ID；空串表示按服务端设置选择。
 * @param {string} message 状态提示文案。
 * @returns {Promise<void>}
 */
async function reloadAfterService(selectId, message) {
  await load();
  if (selectId && (snapshot?.model_profiles || []).some(profile => profile.id === selectId)) {
    $("detectorModelProfile").value = selectId;
    dirty = true;
    serviceEditing = false;
    renderSelectedService();
    renderModelCheck();
    updateControls();
  }
  $("detectorConfigMessage").classList.remove("text-error");
  text("detectorConfigMessage", message);
}

/**
 * 保存当前选中 HTTP 服务的地址与名称（写入 config/models.json，网关热加载）。
 * @returns {Promise<void>}
 */
async function saveService() {
  if (serviceBusy || loading || applying) return;
  const profile = selectedProfile();
  if (!profile) return;
  const baseUrl = $("detectorServiceUrl").value.trim();
  const name = $("detectorServiceName").value.trim();
  const attackTypes = parseAttackTypes($("detectorServiceAttackTypes").value);
  if (!baseUrl) {
    text("detectorConfigMessage", "请填写 HTTP 服务地址。");
    $("detectorServiceUrl").focus();
    return;
  }
  serviceBusy = true;
  const restoreButton = buttonBusy($("saveDetectorService"), "保存中…");
  updateControls();
  try {
    const result = await api("/api/detector/services", {
      method: "POST",
      body: JSON.stringify({ id: profile.id, base_url: baseUrl, name, attack_types: attackTypes }),
      signal: AbortSignal.timeout(15000),
    });
    serviceEditing = false;
    await reloadAfterService(result.profile?.id || profile.id, "服务已保存；网关已热加载。");
    toast("检测服务已保存", true);
  } catch (cause) {
    text("detectorConfigMessage", "保存失败 · " + cause.message);
    $("detectorConfigMessage").classList.add("text-error");
    toast("保存检测服务失败 · " + cause.message);
  } finally {
    serviceBusy = false;
    restoreButton();
    updateControls();
  }
}

/**
 * 新增一个 HTTP 检测服务，只需填写服务地址（名称可选）。
 * @returns {Promise<void>}
 */
async function addService() {
  if (serviceBusy || loading || applying) return;
  const baseUrl = $("newDetectorServiceUrl").value.trim();
  const name = $("newDetectorServiceName").value.trim();
  const attackTypes = parseAttackTypes($("newDetectorServiceAttackTypes").value);
  if (!baseUrl) {
    text("detectorConfigMessage", "请填写 HTTP 服务地址。");
    $("newDetectorServiceUrl").focus();
    return;
  }
  serviceBusy = true;
  const restoreButton = buttonBusy($("addDetectorService"), "添加中…");
  updateControls();
  try {
    const result = await api("/api/detector/services", {
      method: "POST",
      body: JSON.stringify({
        base_url: baseUrl, name,
        ...(attackTypes.length ? { attack_types: attackTypes } : {}),
      }),
      signal: AbortSignal.timeout(15000),
    });
    $("newDetectorServiceUrl").value = "";
    $("newDetectorServiceName").value = "";
    $("newDetectorServiceAttackTypes").value = "";
    serviceEditing = false;
    await reloadAfterService(result.profile?.id || "", "HTTP 服务已添加；选择后点击应用即可切换。");
    // 新增服务后默认将检测器切到模型检测器，方便直接应用。
    $("detectorType").value = "model";
    dirty = true;
    updateControls();
    toast("HTTP 检测服务已添加", true);
  } catch (cause) {
    text("detectorConfigMessage", "添加失败 · " + cause.message);
    $("detectorConfigMessage").classList.add("text-error");
    toast("添加检测服务失败 · " + cause.message);
  } finally {
    serviceBusy = false;
    restoreButton();
    updateControls();
  }
}

/**
 * 删除当前选中的 HTTP 检测服务（正在使用的服务由后端拒绝）。
 * @returns {Promise<void>}
 */
async function deleteService() {
  if (serviceBusy || loading || applying) return;
  const profile = selectedProfile();
  if (!profile) return;
  serviceBusy = true;
  const restoreButton = buttonBusy($("deleteDetectorService"), "删除中…");
  updateControls();
  try {
    await api("/api/detector/services/" + encodeURIComponent(profile.id), {
      method: "DELETE",
      signal: AbortSignal.timeout(15000),
    });
    await reloadAfterService("", "服务已删除。");
    toast("检测服务已删除", true);
  } catch (cause) {
    text("detectorConfigMessage", "删除失败 · " + cause.message);
    $("detectorConfigMessage").classList.add("text-error");
    toast("删除检测服务失败 · " + cause.message);
  } finally {
    serviceBusy = false;
    restoreButton();
    updateControls();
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
    serviceEditing = false;
    renderSelectedService();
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
 * 切换服务下拉框时会清空测试结果。
 * 重置按钮不请求后端，仅丢弃本地未保存修改并重新按当前 snapshot 渲染表单。
 */
export function init() {
  for (const id of ["detectorType", "detectorMode", "detectorThresholdInput", "detectorModelProfile"]) {
    // 任一表单字段被修改即标记 dirty；模型配置切换还有额外联动逻辑。
    const markDirty = () => {
      dirty = true;
      if (id === "detectorModelProfile") {
        // 切换配置后旧的接口测试结果不再对应当前配置。
        modelCheck = null;
        modelCheckId = "";
        const profile = selectedProfile();
        serviceEditing = false;
        renderSelectedService();
        renderModelCheck();
      }
      updateControls();
    };
    $(id).addEventListener("input", markDirty);
    $(id).addEventListener("change", markDirty);
  }
  for (const id of ["detectorServiceUrl", "detectorServiceName", "detectorServiceAttackTypes"]) {
    // 服务地址/名称编辑状态独立于检测器配置，避免状态刷新覆盖正在输入的内容。
    $(id).addEventListener("input", () => { serviceEditing = true; });
    $(id).addEventListener("change", () => { serviceEditing = true; });
  }
  $("saveDetectorService").addEventListener("click", saveService);
  $("deleteDetectorService").addEventListener("click", deleteService);
  $("addDetectorService").addEventListener("click", addService);
  $("applyDetectorConfig").addEventListener("click", apply);
  $("testDetectorModel").addEventListener("click", checkModel);
  $("reloadDetectorConfig").addEventListener("click", load);
  $("reloadDetectorProfiles").addEventListener("click", reloadProfiles);
  $("resetDetectorConfig").addEventListener("click", () => {
    // 复位仅针对本地表单：清除 dirty 后 renderSnapshot 会用快照值回填所有输入框。
    dirty = false;
    serviceEditing = false;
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
