/**
 * 文件：dashboard/static/js/views/settings.js
 * 职责：系统设置页面（路由 id = "settings"）的视图逻辑，集中管理三大块：
 *
 *  1. ARTEX 连接状态（#authBody）：展示 ARTEX 容器是否可达、是否已连接、是否需要初始化；
 *     - 不可达：提示检查容器；
 *     - 已连接：提示凭据已保存在本机，重启后自动登录；
 *     - 未初始化：引导打开 ARTEX 初始化页面；
 *     - 其余情况（初始化完成但自动登录失败）：提供“重新连接”按钮，调用 POST /api/artex/login。
 *
 *  2. 靶场管理（#labList / #labCandidates）：列出已接入且可运行的靶场，支持启动、关闭、重置
 *     （POST /api/labs/{labId}/{start|stop|reset}），未接入的候选项以只读方式展示。
 *
 *  3. LLM 模型配置（#llm* 表单）：从 ARTEX 读取、创建/更新、切换、测试多套 LLM 配置
 *     - GET  /api/artex/llm/profiles          读取已保存配置列表
 *     - POST /api/artex/llm/profiles          新建（id=0）或保存已有配置
 *     - POST /api/artex/llm/profiles/active   切换当前生效配置
 *     - POST /api/artex/llm/test              测试表单中的连接/推理是否可用
 *
 * 渲染采用“签名缓存”策略：只有输入状态签名变化时才重建对应 DOM/HTML，避免 store 高频
 * 刷新导致用户正在编辑的表单被覆盖、按钮重复绑定事件。
 */
import { api } from "../core/api.js";
import { $, badge, buttonBusy, escapeHtml, selectOptions } from "../core/dom.js";
import { getState, refresh } from "../core/store.js";
import { toast } from "../core/toast.js";

/**
 * 页面唯一标识，供路由/菜单匹配（对应 HTML 中 id="settings" 的页面区块）。
 * @type {string}
 */
export const id = "settings";

/**
 * ARTEX 连接区域渲染签名缓存（[reachable, connected, initialized, error] 拼接）。
 * 签名未变时跳过 renderAuth，避免每次状态轮询都重建按钮与重新绑定点击事件。
 */
let lastAuthSig = "";
/** 靶场列表渲染签名缓存，包含各靶场运行状态与进行中的待处理动作；变化时才重建列表。 */
let lastLabSig = "";
/** 候选靶场列表（未接入项）渲染签名缓存。 */
let lastCatalogSig = "";
/**
 * LLM 表单是否已被“钉住”（用户手动选择/编辑过配置）。
 * 一旦为真，后续 store 刷新不会用服务端的当前/默认配置覆盖表单内容，防止打断编辑。
 */
let llmPinned = false;
/** LLM 配置是否正在保存（含保存新配置与切换当前配置），用于禁用控件并防重入。 */
let llmSaving = false;
/** LLM 连接测试是否正在进行，用于禁用控件并防重入。 */
let llmTesting = false;
/**
 * 从 ARTEX 读取到的已保存 LLM 配置数组，每项至少含
 * id、name、provider、model、is_default、key_set、api_key_hint、proxy_set 等字段。
 * @type {Array<object>}
 */
let llmProfiles = [];
/** 当前连接状态下是否已成功读取过一次 LLM 配置列表。 */
let llmProfilesLoaded = false;
/** LLM 配置列表是否正在请求中（防止并发重复请求）。 */
let llmProfilesLoading = false;
/**
 * 本次连接周期内是否已经尝试过自动读取配置列表。
 * 用于避免读取失败后每次 renderLLM 都立刻重试造成请求风暴；断开重连时会重置。
 */
let llmProfilesAttempted = false;
/**
 * 当前表单对应/选中的已保存配置 ID（字符串形式）；空字符串表示正在编辑“新配置”
 * 或尚未选中任何配置。
 */
let llmSelectedProfileId = "";
/** 上一次渲染时 ARTEX 是否已连接；用于在连接状态切换时重置配置列表加载标志。 */
let lastLLMConnected = false;
/** renderLLM 的完整渲染签名缓存（序列化所有影响 LLM 区域展示的状态）。 */
let lastLLMSignature = "";
/**
 * 各靶场正在进行的异步动作映射：lab_id -> "start" | "stop" | "reset"。
 * 存在条目的靶场在列表里显示“启动中/关闭中/重置中”并禁用对应按钮。
 * @type {Map<string, string>}
 */
const pendingLabActions = new Map();

/**
 * 安全获取全局 store 状态，未初始化时返回空对象，避免调用处反复判空。
 * @returns {object} 当前 store 状态对象（只读使用）。
 */
function stateData() {
  return getState() || {};
}

/**
 * 渲染 ARTEX 连接状态卡片（标签 #authTag 与主体 #authBody）。
 * @param {object} state 全局 store 状态，使用其 artex 字段：
 *   { reachable, connected, initialized, url, error }。
 * @returns {void}
 * 签名未变化时直接返回（不重建 DOM），从而保留 #retryAuth 按钮上已绑定的事件监听器。
 * 副作用：在“自动登录失败”态下每次签名变化时重新渲染按钮并绑定点击事件；
 * 点击后 POST /api/artex/login（空对象请求体，由后端用本机保存凭据登录），成功后 refresh()。
 */
function renderAuth(state) {
  const loadingEnvironment = !state || state.indexOnly || !state.artex;
  const artex = state?.artex || {};
  const signature = loadingEnvironment
    ? "loading"
    : [artex.reachable, artex.connected, artex.initialized, artex.error].join("|");
  if (signature === lastAuthSig) return;
  lastAuthSig = signature;
  if (loadingEnvironment) {
    badge("authTag", "读取中", "warn");
    $("authBody").innerHTML = `<div class="hint">正在读取 ARTEX 连接状态…</div>`;
    return;
  }
  const artexUrl = browserUrl(artex.url) || artex.url || "";
  const setupUrl = browserUrl(`${(artex.url || "").replace(/\/+$/, "")}/setup`);

  if (!artex.reachable) {
    badge("authTag", "不可达", "bad");
    $("authBody").innerHTML = `<div class="hint">无法访问 ${escapeHtml(artexUrl)}，请确认 ARTEX 容器在运行。</div>`;
    return;
  }
  if (artex.connected) {
    badge("authTag", "已连接", "ok");
    $("authBody").innerHTML = `<div class="hint">已自动连接：<code>${escapeHtml(artexUrl)}</code>。凭据保存在本机，重启控制台后会自动登录。</div>`;
    return;
  }
  if (!artex.initialized) {
    badge("authTag", "需初始化", "warn");
    // 未初始化时引导用户在新标签页完成 ARTEX /setup，随后控制台会自动保存凭据并连接。
    $("authBody").innerHTML = `<div class="hint">ARTEX 尚未初始化。请先打开
      <a href="${escapeHtml(setupUrl)}" target="_blank" rel="noreferrer">ARTEX 初始化页面</a>
      设置管理员密码；完成一次后控制台会保存凭据并自动连接。</div>`;
    return;
  }

  badge("authTag", "自动连接失败", "warn");
  $("authBody").innerHTML = `
    <div class="hint">控制台启动时会用本机保存的凭据自动登录。可以重试；如果从未保存过，
      设置一次环境变量 <code>ARTEX_PASSWORD</code> 后重启控制台。</div>
    <div class="actions"><button class="primary" id="retryAuth">重新连接</button></div>`;
  $("retryAuth").addEventListener("click", async () => {
    const button = $("retryAuth");
    const restoreButton = buttonBusy(button, "连接中…");
    try {
      await api("/api/artex/login", { method: "POST", body: "{}" });
      toast("已连接 ARTEX", true);
      // 登录成功后刷新全局状态，renderAuth 会依据新的 connected 值重绘为“已连接”。
      await refresh();
    } catch (cause) {
      toast(cause.message);
    } finally {
      restoreButton();
    }
  });
}

/**
 * 渲染已接入且可运行的靶场列表（#labList）及其状态标签（#labTag）。
 * @param {object} state 全局 store 状态，读取 lab_catalog 数组：
 *   每项含 lab_id、name、notes、kind、catalog_status、can_run、running、entry_url。
 * @returns {void}
 * 筛选规则：只展示 catalog_status === "integrated" 且 can_run 为真的靶场；
 *   #labTag 显示“运行中数量/总数 运行”，无已接入靶场时显示固定文案。
 * 缓存策略：以“各靶场 ID:运行状态:进行中动作”拼接签名，与 lastLabSig 比较；未变化时跳过
 *   列表重建和按钮事件重绑，只继续渲染候选靶场。
 * 副作用：重建列表时通过 querySelectorAll 为每个操作按钮重新绑定点击监听；
 *   动作进行中会在 pendingLabActions 记录状态，并在 action 完成后 refresh() 全局状态。
 */
function renderLabs(state) {
  const labs = (state.lab_catalog || []).filter((lab) =>
    lab.catalog_status === "integrated" && lab.can_run
  );
  const running = labs.filter((lab) => lab.running).length;
  $("labTag").textContent = labs.length ? `${running}/${labs.length} 运行` : "无已接入靶场";
  $("labTag").className = "tag " + (running ? "ok" : "");
  // 签名同时包含 pending 动作，确保点击按钮进入“启动中/关闭中/重置中”时列表会重绘。
  const signature = labs.length
    ? labs.map((lab) => `${lab.lab_id}:${lab.running}:${pendingLabActions.get(lab.lab_id) || ""}`).join("|")
    : "empty";
  if (signature !== lastLabSig) {
    lastLabSig = signature;
    $("labList").innerHTML = labs.length ? labs.map((lab) => `
      <div class="lab-row">
        <div class="lab-main">
          <div class="lab-name"><span class="dot ${lab.running ? "ok" : "bad"}"></span>${escapeHtml(lab.name)}</div>
          <div class="lab-sub">${escapeHtml(lab.notes || "")} · ${escapeHtml(lab.kind)}</div>
        </div>
        <div class="lab-actions">
          <span class="tag ${pendingLabActions.has(lab.lab_id) ? "warn" : lab.running ? "ok" : ""}">${pendingLabActions.has(lab.lab_id)
            ? (pendingLabActions.get(lab.lab_id) === "start" ? "启动中" : pendingLabActions.get(lab.lab_id) === "stop" ? "关闭中" : "重置中")
            : lab.running ? "运行中" : "已关闭"}</span>
          ${lab.running && labEntryUrl(lab) ? `<a class="lab-open" href="${escapeHtml(labEntryUrl(lab))}" target="_blank" rel="noopener noreferrer">进入靶场 ↗</a>` : ""}
          <button data-lab="${escapeHtml(lab.lab_id)}" data-act="${lab.running ? "stop" : "start"}"
            class="${[lab.running ? "danger" : "", pendingLabActions.has(lab.lab_id) ? "is-loading" : ""].filter(Boolean).join(" ")}"
            ${pendingLabActions.has(lab.lab_id) ? "disabled aria-busy=\"true\"" : ""}>${pendingLabActions.has(lab.lab_id)
              ? (pendingLabActions.get(lab.lab_id) === "start" ? "启动中…" : pendingLabActions.get(lab.lab_id) === "stop" ? "关闭中…" : "重置中…")
              : lab.running ? "关闭" : "启动"}</button>
          <button data-lab="${escapeHtml(lab.lab_id)}" data-act="reset" class="lab-reset" ${pendingLabActions.has(lab.lab_id) ? "disabled" : ""}>重置</button>
        </div>
      </div>`).join("") : `<div class="empty">暂无已接入且可运行的靶场。</div>`;
    $("labList").querySelectorAll("button[data-lab]").forEach((button) => {
      button.addEventListener("click", async () => {
        const labId = button.dataset.lab;
        const action = button.dataset.act;
        const lab = labs.find((item) => item.lab_id === labId);
        // 重置会清空实验数据并重启，属于破坏性操作，必须先经用户确认。
        if (action === "reset" && !window.confirm(`重置 ${lab?.name || labId} 会清空该靶场的实验数据并恢复初始数据，然后重新启动。确定继续吗？`)) return;
        // 同一靶场已有进行中的动作时忽略重复点击。
        if (pendingLabActions.has(labId)) return;
        pendingLabActions.set(labId, action);
        // 清空缓存签名强制重绘，立即把该行切到进行中状态并禁用按钮。
        lastLabSig = "";
        renderLabs(stateData());
        const restoreButton = buttonBusy(button,
          action === "start" ? "启动中…" : action === "stop" ? "关闭中…" : "重置中…");
        try {
          const result = await api(`/api/labs/${labId}/${action}`, { method: "POST" });
          if (!result.ok) throw new Error(result.error || `${labId} 操作失败`);
          // 根据动作与最终运行状态选择提示：启动/重置成功给正向 toast，关闭成功或“仍在运行”给出对应提示。
          if (action === "start" && result.running) {
            toast(`${labId} 已启动，可点击“进入靶场”`, true);
          } else if (action === "reset" && result.running) {
            toast(`${labId} 已重置并启动`, true);
          } else {
            toast(result.running ? `${labId} 仍在运行` : `${labId} 已停止`, !result.running);
          }
        } catch (cause) {
          toast(cause.message);
        } finally {
          // 无论成功失败都移除 pending 标记、恢复按钮，并清空两类缓存签名后刷新全局状态。
          pendingLabActions.delete(labId);
          restoreButton();
          lastLabSig = "";
          lastCatalogSig = "";
          await refresh();
        }
      });
    });
  }
  // 即使已接入列表未变化，候选列表的同步渲染仍放在这里执行（内部自带签名缓存）。
  renderLabCandidates(state);
}

/**
 * 判断主机名是否只能在服务器本机访问（回环地址或容器内部的单标签服务名）。
 * @param {string} hostname URL.hostname 的值。
 * @returns {boolean} 属于本机/内部主机时返回 true。
 */
function isServerLocalHost(hostname) {
  const host = String(hostname || "").toLowerCase();
  return host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]"
    || (host !== "" && !host.includes(".") && !host.includes(":"));
}

/**
 * 把仅服务器本机可访问的 URL 改写为当前浏览器所在主机，避免局域网访问时跳到 127.0.0.1。
 * @param {string} rawUrl 后端返回的 URL（如 ARTEX 地址）。
 * @returns {string} 仅允许 http:/https: 协议的绝对 URL；解析失败或协议不符合时返回空字符串。
 */
function browserUrl(rawUrl) {
  let url;
  try {
    url = new URL(rawUrl || "", window.location.href);
  } catch {
    return "";
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") return "";
  if (isServerLocalHost(url.hostname) && url.hostname.toLowerCase() !== window.location.hostname.toLowerCase()) {
    url.hostname = window.location.hostname;
  }
  return url.href;
}

/**
 * 校验并解析靶场的访问入口地址。
 * 局域网访问时，靶场入口（loopback 端口 18080-18085）只绑定服务器回环，需改用监听所有网卡的网关端口。
 * @param {object} lab 靶场目录项，使用其 entry_url 与 gateway_port 字段。
 * @returns {string} 仅允许 http:/https: 协议的绝对 URL；解析失败、为空或协议不符合时返回空字符串。
 */
function labEntryUrl(lab) {
  let url;
  try {
    url = new URL(lab.entry_url || "", window.location.href);
  } catch {
    return "";
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") return "";
  const currentHost = window.location.hostname;
  const currentIsLocal = isServerLocalHost(currentHost);
  if (!currentIsLocal && isServerLocalHost(url.hostname) && url.hostname.toLowerCase() !== currentHost.toLowerCase()) {
    url.hostname = currentHost;
    if (lab.gateway_port) url.port = String(lab.gateway_port);
  }
  return url.href;
}

/**
 * 渲染尚未接入的候选靶场列表（#labCandidates），只读展示名称、技术栈与备注。
 * @param {object} state 全局 store 状态，读取 lab_catalog。
 * @returns {void}
 * 筛选条件：catalog_status !== "integrated" 的条目。
 * 缓存策略：以 “lab_id:catalog_status” 拼接签名，未变化时跳过重建；容器不存在时直接返回。
 */
function renderLabCandidates(state) {
  const container = $("labCandidates");
  if (!container) return;
  const candidates = (state.lab_catalog || []).filter((item) => item.catalog_status !== "integrated");
  const signature = candidates.map((item) => `${item.lab_id}:${item.catalog_status}`).join("|");
  if (signature === lastCatalogSig) return;
  lastCatalogSig = signature;
  if (!candidates.length) {
    container.innerHTML = `<div class="empty">暂无候选靶场。</div>`;
    return;
  }
  container.innerHTML = candidates.map((item) => {
    return `
    <div class="lab-row candidate-lab">
      <div class="lab-main">
        <div class="lab-name"><span class="dot"></span>${escapeHtml(item.name)}
          <span class="muted">· ${escapeHtml([item.language, item.framework, item.database].filter(Boolean).join(" / "))}</span></div>
        <div class="lab-sub">${escapeHtml(item.notes || "")}</div>
      </div>
      <div class="lab-actions">
        <span class="tag">候选 · 待接入</span>
      </div>
    </div>`;
  }).join("");
}

/**
 * 设置 LLM 配置状态提示文案（#llmProfileStatus）并切换错误/加载样式类。
 * @param {string} message 要展示的状态文本。
 * @param {{error?: boolean, loading?: boolean}} [options] error 为真加 text-error 类，
 *   loading 为真加 loading-message 类；未传时两者都会移除。
 * @returns {void}
 */
function llmProfileStatus(message, { error = false, loading = false } = {}) {
  const node = $("llmProfileStatus");
  node.textContent = message;
  node.classList.toggle("text-error", error);
  node.classList.toggle("loading-message", loading);
}

/**
 * 查找当前选中的已保存 LLM 配置对象。
 * @returns {object|null} 在 llmProfiles 中匹配 llmSelectedProfileId 的配置；新配置或未匹配时为 null。
 * 比较时统一转成字符串，兼容后端返回数字/字符串两种 id 类型。
 */
function selectedLLMProfile() {
  return llmProfiles.find(profile => String(profile.id) === String(llmSelectedProfileId)) || null;
}

/**
 * 根据当前连接状态、忙碌标志、已保存配置列表与选中项，统一刷新 LLM 配置表单控件：
 * 配置下拉框选项、按钮可用性、字段禁用状态、API Key 与代理输入框的占位提示。
 * @param {object} state 全局 store 状态，读取 artex.connected 决定是否连接 ARTEX。
 * @returns {void}
 * 规则：
 *  - 未连接 ARTEX 或任一忙碌标志为真时，除配置重载按钮外全部禁用；
 *  - “设为当前使用”按钮仅在选中了非默认配置时显示，且要求该配置已保存密钥（key_set）；
 *  - API Key 与代理输入框不回填明文：已保存时通过 placeholder 提示“留空保留已存密钥/代理”。
 */
function renderLLMProfileControls(state) {
  const connected = Boolean(state?.artex?.connected);
  const busy = llmProfilesLoading || llmSaving || llmTesting;
  selectOptions($("llmProfileSelect"), [
    { id: "", title: "选择配置，或新建配置" },
    ...llmProfiles.map(profile => ({
      id: String(profile.id),
      title: `${profile.name} · ${profile.provider} / ${profile.model}${profile.is_default ? " · 当前使用" : ""}`,
    })),
  ], "暂无已保存配置");
  $("llmProfileSelect").value = llmSelectedProfileId;
  $("llmProfileSelect").disabled = !connected || busy || !llmProfiles.length;
  $("llmNew").disabled = !connected || busy;
  $("llmProfileReload").disabled = !connected || llmProfilesLoading;

  const selected = selectedLLMProfile();
  $("llmActivate").hidden = !selected || selected.is_default;
  $("llmActivate").disabled = !connected || busy || !selected?.key_set;
  // 表单字段统一按“未连接或忙碌即禁用”处理。
  for (const id of ["llmName", "llmProvider", "llmModel", "llmBase", "llmKey", "llmEffort", "llmThinking",
    "llmContextWindow", "llmMaxTokens", "llmMaxTokensField", "llmStreaming", "llmRatePerSecond",
    "llmRatePerMinute", "llmPriority", "llmSessionHeaderKey", "llmProxy", "llmPoolExclude"]) {
    $(id).disabled = !connected || busy;
  }
  $("llmSave").disabled = !connected || busy;
  $("llmTest").disabled = !connected || busy;
  // 敏感字段不显示已保存值，只用占位符提示“留空表示沿用已保存内容”。
  $("llmKey").placeholder = selected?.key_set
    ? `已保存密钥${selected.api_key_hint ? "（" + selected.api_key_hint + "）" : ""}，留空保持不变，输入新值覆盖…`
    : "输入 API Key（明文显示）…";
  $("llmProxy").placeholder = selected?.proxy_set
    ? "已保存代理；留空保留，输入新值覆盖…"
    : "例如 http://127.0.0.1:7890 或 socks5://…";
}

/**
 * 用已保存的 LLM 配置对象回填表单字段。
 * @param {object} profile 后端返回的配置对象。
 * @returns {void}
 * 约定：密钥（api_key）和代理（proxy）永远不会从后端回显，因此每次都把 #llmKey 与 #llmProxy
 * 清空（空值在保存时由后端解释为“保留原值”）；#llmKey 是明文文本框，输入内容对用户可见；数值型字段缺省按 0 回填；
 * streaming 字段除显式 false 外都显示为 "true"。
 */
function fillLLMProfile(profile) {
  $("llmName").value = profile.name || "";
  $("llmProvider").value = profile.provider || "anthropic";
  $("llmModel").value = profile.model || "";
  $("llmBase").value = profile.base_url || "";
  $("llmEffort").value = profile.reasoning_effort || "";
  $("llmThinking").value = profile.thinking_type || "";
  $("llmContextWindow").value = Number(profile.context_window_k || 0);
  $("llmMaxTokens").value = Number(profile.max_tokens || 0);
  $("llmMaxTokensField").value = profile.max_tokens_field || "";
  $("llmStreaming").value = profile.streaming === false ? "false" : "true";
  $("llmRatePerSecond").value = Number(profile.rate_per_second || 0);
  $("llmRatePerMinute").value = Number(profile.rate_per_minute || 0);
  $("llmPriority").value = Number(profile.priority || 0);
  $("llmSessionHeaderKey").value = profile.session_header_key || "";
  $("llmProxy").value = "";
  $("llmPoolExclude").checked = Boolean(profile.pool_exclude);
  $("llmKey").value = "";
}

/**
 * 用户在配置下拉框中选中某条配置时的处理：载入表单、钉住编辑状态、刷新控件与提示文案。
 * @param {string|number} profileId 选中的配置 ID。
 * @returns {void}
 * 若 ID 在本地列表中找不到，则视为新配置（清空选中 ID）；llmPinned 置真后，后续 store 刷新
 * 不会再自动回填/覆盖用户正在查看或编辑的内容。
 */
function selectLLMProfile(profileId) {
  const profile = llmProfiles.find(item => String(item.id) === String(profileId));
  llmSelectedProfileId = profile ? String(profile.id) : "";
  llmPinned = true;
  if (profile) fillLLMProfile(profile);
  renderLLMProfileControls(stateData());
  llmProfileStatus(profile
    ? profile.is_default ? "这是当前正在使用的配置。" : "配置已载入；保存修改不会自动切换正在使用的配置。"
    : "新配置尚未保存。保存后可随时切换为当前配置。");
}

/**
 * 从 ARTEX 读取已保存的 LLM 配置列表并同步到界面。
 * @param {{selectedId?: string|number|null, button?: HTMLElement|null}} [options]
 *   selectedId：读取后希望选中的配置 ID；调用方显式传入（即使为 null 也视为“按后端默认选择”）
 *   时会允许覆盖表单回填，否则尊重 llmPinned，避免覆盖用户未保存的编辑。
 *   button：触发加载的按钮，用于展示“读取中…”忙碌态。
 * @returns {Promise<void>} 不抛出异常；失败时展示错误状态（若由按钮触发还会 toast）。
 * 后端 API：GET /api/artex/llm/profiles，返回 { profiles: [...] }。
 * 并发控制：llmProfilesLoading 为真或未连接 ARTEX 时直接返回。
 * 副作用：成功后写入 llmProfiles、llmProfilesLoaded、llmProfilesAttempted，并按优先级选择配置：
 *   1) 指定的 selectedId；2) 未钉住时的后端默认配置（is_default）；3) 保留原 selectedId。
 */
async function loadLLMProfiles({ selectedId = null, button = null } = {}) {
  if (llmProfilesLoading) return;
  if (!stateData()?.artex?.connected) {
    llmProfileStatus("连接 ARTEX 后才能读取和切换已保存配置。");
    return;
  }
  llmProfilesLoading = true;
  // 标记本次连接已尝试过读取，避免 renderLLM 中的自动加载逻辑反复触发。
  llmProfilesAttempted = true;
  // 未传按钮时给一个空操作，统一后续 finally 的调用方式。
  const restoreButton = button ? buttonBusy(button, "读取中…") : () => {};
  llmProfileStatus("正在读取 ARTEX 中已保存的配置…", { loading: true });
  renderLLMProfileControls(stateData());
  try {
    const response = await api("/api/artex/llm/profiles");
    llmProfiles = Array.isArray(response.profiles) ? response.profiles : [];
    llmProfilesLoaded = true;
    // selectedId == null 表示未显式指定（来自自动加载），沿用当前选中 ID；否则以调用方传入为准（含空串）。
    const preferred = selectedId == null ? llmSelectedProfileId : String(selectedId);
    // 只有在显式指定了 selectedId、或用户尚未编辑（未钉住）、或没有选中 ID 时才回填表单。
    const shouldFill = selectedId != null || !llmPinned || !preferred;
    let profile = llmProfiles.find(item => String(item.id) === preferred);
    // 未钉住且之前选中的配置已不存在时，回退到后端的默认/当前使用配置。
    if (!profile && !llmPinned) profile = llmProfiles.find(item => item.is_default);
    if (profile) {
      llmSelectedProfileId = String(profile.id);
      if (shouldFill) {
        fillLLMProfile(profile);
        llmPinned = true;
      }
    } else if (preferred && !llmProfiles.some(item => String(item.id) === preferred)) {
      // 之前选中的配置已从列表中消失，清空选中 ID 并提示未保存状态。
      llmSelectedProfileId = "";
    }
    llmProfileStatus(llmProfiles.length
      ? `已读取 ${llmProfiles.length} 条配置。${llmProfiles.some(item => item.is_default) ? "标记“当前使用”的配置正在驱动 ARTEX。" : "尚未设置当前配置。"}`
      : "暂无已保存配置。填写名称、模型和 API Key 后保存即可添加。");
  } catch (cause) {
    llmProfilesLoaded = false;
    llmProfileStatus("读取配置列表失败 · " + cause.message, { error: true });
    if (button) toast(cause.message);
  } finally {
    llmProfilesLoading = false;
    restoreButton();
    renderLLMProfileControls(stateData());
  }
}

/**
 * 渲染 LLM 配置区域（标签 #llmTag、提示 #llmHint 以及整个表单控件状态）。
 * @param {object} state 全局 store 状态，使用 artex.connected 与 artex.llm：
 *   llm = { configured, cached, provider, model, base_url, key_set, reasoning_effort, ... }。
 * @returns {void}
 * 渲染缓存：把 llm 对象、连接状态、钉住标志、选中 ID、所有忙碌/加载标志、配置列表摘要
 *   序列化为 renderSignature，与上次相同则直接返回，避免高频刷新覆盖用户输入。
 * 连接状态切换时重置 llmProfilesLoaded / llmProfilesAttempted，让重连后重新读取配置列表。
 * 注意：用户未钉住且没有选中配置时，会用 store 中当前（或缓存）LLM 配置回填表单；
 *   已钉住或已选中某配置时不会覆盖用户内容。
 * 副作用：当已连接且尚未加载过配置列表时，自动触发一次 loadLLMProfiles()（不阻塞渲染）。
 */
function renderLLM(state) {
  const artex = state.artex || {};
  const llm = artex.llm || {};
  const connected = Boolean(artex.connected);
  const cached = llm.cached === true;
  // 完整渲染签名：任何会影响本区域展示的状态变化都会触发重建/刷新。
  const renderSignature = JSON.stringify([
    llm, connected, llmPinned, llmSelectedProfileId, llmProfilesLoading,
    llmSaving, llmTesting, llmProfilesLoaded, llmProfilesAttempted,
    llmProfiles.map((profile) => [
      profile.id, profile.name, profile.provider, profile.model,
      profile.is_default, profile.key_set, profile.api_key_hint, profile.proxy_set,
    ]),
  ]);
  if (renderSignature === lastLLMSignature) return;
  lastLLMSignature = renderSignature;
  // 连接状态发生变化（尤其是断开后重新连接）时，允许重新自动读取配置列表。
  if (connected !== lastLLMConnected) {
    lastLLMConnected = connected;
    llmProfilesLoaded = false;
    llmProfilesAttempted = false;
  }

  if (connected) {
    badge("llmTag", llm.configured ? "已配置" : "未配置", llm.configured ? "ok" : "warn");
  } else {
    badge("llmTag", cached ? "缓存配置" : "待连接", cached ? "warn" : "");
  }

  // 仅在“未钉住 + 无选中配置”时用 store 的当前配置回填表单（只回填基础字段，不透出密钥）。
  if ((llm.configured || cached) && !llmPinned && !llmSelectedProfileId) {
    $("llmName").value = llm.model ? `${llm.provider || "LLM"} ${llm.model}` : "";
    $("llmModel").value = llm.model || "";
    $("llmProvider").value = llm.provider || "anthropic";
    $("llmBase").value = llm.base_url || "";
    $("llmEffort").value = llm.reasoning_effort || "";
    $("llmThinking").value = llm.thinking_type || "";
    $("llmContextWindow").value = Number(llm.context_window_k || 0);
    $("llmRatePerSecond").value = Number(llm.rate_per_second || 0);
    $("llmRatePerMinute").value = Number(llm.rate_per_minute || 0);
    $("llmProxy").value = "";
  }

  if (!connected) {
    $("llmHint").innerHTML = cached
      ? `ARTEX 当前未连接，显示上次同步的配置：<code>${escapeHtml(llm.provider || "")} / ${escapeHtml(llm.model || "")}</code>。恢复连接后可管理配置。`
      : "等待 ARTEX 自动连接；连接后可管理多条模型配置。";
    // 未连接时如果本地还保留着之前读到的配置列表，明确告知这是旧数据。
    if (llmProfiles.length) llmProfileStatus("ARTEX 未连接，显示上次读取的配置列表；连接后可切换。");
    renderLLMProfileControls(state);
    return;
  }
  $("llmHint").innerHTML = llm.configured
    ? `当前：<code>${escapeHtml(llm.provider)} / ${escapeHtml(llm.model)}</code>` +
      (llm.key_set ? "，密钥已保存" : "，密钥未设置") +
      `，思考：${escapeHtml(llm.reasoning_effort || "默认")}`
    : "配置保存在 ARTEX 的配置库；切换配置会立即应用。Base URL 可只填主机（如 <code>http://192.168.38.36</code>），会自动补 <code>/v1</code>。";
  renderLLMProfileControls(state);
  // 已连接且本连接周期内尚未尝试读取配置列表时，自动加载一次；读取失败后因 attempted 为真不会死循环重试。
  if (!llmProfilesLoaded && !llmProfilesLoading && !llmProfilesAttempted) void loadLLMProfiles();
}

/**
 * 从当前表单控件收集 POST /api/artex/llm/profiles 与 /test 所需的请求体。
 * @returns {object} 字段包括 provider、model、base_url、api_key、reasoning_effort、thinking_type、
 *   context_window_k、max_tokens、max_tokens_field、streaming、rate_per_second、rate_per_minute、
 *   priority、session_header_key、pool_exclude、proxy。
 * 约定：数值字段空值按 0；api_key 不 trim（保留用户原样输入，空串表示保留已存密钥）；
 *   base_url/model/session_header_key/proxy 去除首尾空白。
 */
function llmPayload() {
  return {
    provider: $("llmProvider").value,
    model: $("llmModel").value.trim(),
    base_url: $("llmBase").value.trim(),
    api_key: $("llmKey").value,
    reasoning_effort: $("llmEffort").value,
    thinking_type: $("llmThinking").value,
    context_window_k: Number($("llmContextWindow").value || 0),
    max_tokens: Number($("llmMaxTokens").value || 0),
    max_tokens_field: $("llmMaxTokensField").value,
    streaming: $("llmStreaming").value === "true",
    rate_per_second: Number($("llmRatePerSecond").value || 0),
    rate_per_minute: Number($("llmRatePerMinute").value || 0),
    priority: Number($("llmPriority").value || 0),
    session_header_key: $("llmSessionHeaderKey").value.trim(),
    pool_exclude: $("llmPoolExclude").checked,
    proxy: $("llmProxy").value.trim(),
  };
}

/**
 * 切换到“新建 LLM 配置”状态：清空选中 ID 与表单，并填入合理的默认值。
 * @returns {void}
 * 默认值：provider=anthropic、reasoning_effort=medium、streaming=true、其余数值/文本为空或 0。
 * 同时把 llmPinned 置真，防止随后的 store 刷新用旧配置覆盖空白表单。
 */
function newLLMProfile() {
  llmSelectedProfileId = "";
  llmPinned = true;
  $("llmName").value = "";
  $("llmProvider").value = "anthropic";
  $("llmModel").value = "";
  $("llmBase").value = "";
  $("llmKey").value = "";
  $("llmEffort").value = "medium";
  $("llmThinking").value = "";
  $("llmContextWindow").value = 0;
  $("llmMaxTokens").value = 0;
  $("llmMaxTokensField").value = "";
  $("llmStreaming").value = "true";
  $("llmRatePerSecond").value = 0;
  $("llmRatePerMinute").value = 0;
  $("llmPriority").value = 0;
  $("llmSessionHeaderKey").value = "";
  $("llmProxy").value = "";
  $("llmPoolExclude").checked = false;
  renderLLMProfileControls(stateData());
  llmProfileStatus("新配置尚未保存。填写名称、模型和 API Key 后保存。");
}

/**
 * 保存当前 LLM 配置表单：新建（id=0）或更新已有配置（id=选中的配置 ID）。
 * @returns {Promise<void>}
 * 校验：名称与模型名称必填；新建配置时 API Key 必填（已有配置可留空以沿用已存密钥）。
 * 后端 API：POST /api/artex/llm/profiles，请求体为 llmPayload() 加上 id 与 name。
 * 成功后清空密钥输入框、以返回的配置 ID 重新加载配置列表、toast 提示并 refresh() 全局状态；
 * 注意保存不会自动切换“当前使用”的配置，需要用户另行点击“设为当前使用”。
 * 副作用：保存期间 llmSaving 为真以禁用控件；结束后重新渲染 LLM 区域。
 */
async function saveLLM() {
  if (llmSaving || llmTesting) return;
  const payload = llmPayload();
  // id=0 约定表示新建；llmSelectedProfileId 为空（新配置状态）时即发送 0。
  payload.id = llmSelectedProfileId ? Number(llmSelectedProfileId) : 0;
  payload.name = $("llmName").value.trim();
  if (!payload.name || !payload.model) {
    toast("请填写配置名称和模型名称。");
    return;
  }
  // 新建配置没有可沿用的已存密钥，必须显式提供 API Key。
  if (!payload.id && !payload.api_key.trim()) {
    toast("新配置需要填写 API Key。");
    return;
  }
  llmSaving = true;
  const restoreButton = buttonBusy($("llmSave"), "保存中…");
  try {
    const result = await api("/api/artex/llm/profiles", { method: "POST", body: JSON.stringify(payload) });
    $("llmKey").value = "";
    // 保存后按返回的配置 ID 重新读取列表，确保表单与后端的新配置（含生成的 id/掩码提示）一致。
    await loadLLMProfiles({ selectedId: result.id });
    toast("LLM 配置已保存；可通过配置列表切换", true);
    await refresh();
  } catch (cause) {
    toast(cause.message);
  } finally {
    llmSaving = false;
    restoreButton();
    renderLLM(stateData());
  }
}

/**
 * 将当前选中的已保存 LLM 配置设为 ARTEX 正在使用的配置。
 * @returns {Promise<void>}
 * 前置条件：存在选中配置、它不是默认/当前配置、且已保存密钥（key_set 为真），否则直接返回。
 * 后端 API：POST /api/artex/llm/profiles/active，请求体 { id: Number(profile.id) }。
 * 成功后重新加载配置列表（保留选中 ID）、refresh() 全局状态并提示已切换。
 */
async function activateLLMProfile() {
  if (llmSaving || llmTesting) return;
  const profile = selectedLLMProfile();
  if (!profile || profile.is_default || !profile.key_set) return;
  llmSaving = true;
  const restoreButton = buttonBusy($("llmActivate"), "切换中…");
  try {
    await api("/api/artex/llm/profiles/active", {
      method: "POST",
      body: JSON.stringify({ id: Number(profile.id) }),
    });
    await loadLLMProfiles({ selectedId: profile.id });
    await refresh();
    toast(`已切换到「${profile.name}」`, true);
  } catch (cause) {
    toast(cause.message);
  } finally {
    llmSaving = false;
    restoreButton();
    renderLLM(stateData());
  }
}

/**
 * 使用当前表单内容测试 LLM 连接/调用是否可用（不会保存配置）。
 * @returns {Promise<void>}
 * 校验：表单 API Key 为空时，必须选中了已保存密钥的配置（此时把 profile_id 发给后端，
 * 后端可用已存密钥补全），否则提示需要填写 API Key。
 * 后端 API：POST /api/artex/llm/test，请求体为 llmPayload()（有选中配置时附加 profile_id）。
 * 结果判定：只有 ok !== false、success !== false 且无 error 字段才算通过，其余视为失败并展示原因。
 */
async function testLLM() {
  if (llmSaving || llmTesting) return;
  const payload = llmPayload();
  const profile = selectedLLMProfile();
  if (!payload.api_key.trim() && !profile?.key_set) {
    toast("请填写 API Key，或选择已保存密钥的配置。");
    return;
  }
  // 选中了已有配置时附带 profile_id，让后端在 api_key 留空时改用该配置已保存的密钥进行测试。
  if (profile) payload.profile_id = Number(profile.id);
  llmTesting = true;
  const restoreButton = buttonBusy($("llmTest"), "测试中…");
  try {
    const result = await api("/api/artex/llm/test", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    const ok = !(result.ok === false || result.success === false || result.error);
    toast(ok ? "连接测试通过" : "测试失败: " + (result.error || result.message || JSON.stringify(result)), ok);
  } catch (cause) {
    toast(cause.message);
  } finally {
    llmTesting = false;
    restoreButton();
    renderLLM(stateData());
  }
}

/**
 * 设置页面统一渲染入口：依次刷新 ARTEX 连接状态、靶场列表、LLM 配置区域。
 * @param {object} state 全局 store 状态；为空（尚未就绪）时直接跳过。
 * @returns {void}
 * 各子区域的签名缓存由对应 render 函数自行维护，因此重复调用开销很小。
 */
function render(state) {
  if (!state) return;
  renderAuth(state);
  renderLabs(state);
  renderLLM(state);
}

/**
 * 设置页面初始化：一次性绑定 LLM 区域的按钮、下拉框及“表单被编辑即钉住”的监听。
 * 由前端入口在启动时调用一次。
 * @returns {void}
 * 事件绑定说明：
 *  - 保存/测试/设为当前/新建/重载按钮直接绑定对应处理函数；
 *  - 配置下拉框：选中非空 ID 载入该配置，选回空项则切到“新建配置”；
 *  - 文本/数值输入监听通过 document 上的事件委托注册，命中对应字段 ID 时将 llmPinned 置真，
 *    同样地，下拉/复选框字段通过 change 事件置真。这样无需给每个字段单独绑定闭包。
 */
export function init() {
  $("llmSave").addEventListener("click", saveLLM);
  $("llmTest").addEventListener("click", testLLM);
  $("llmActivate").addEventListener("click", activateLLMProfile);
  $("llmNew").addEventListener("click", newLLMProfile);
  $("llmProfileReload").addEventListener("click", event => loadLLMProfiles({ button: event.currentTarget }));
  $("llmProfileSelect").addEventListener("change", event => {
    if (event.currentTarget.value) selectLLMProfile(event.currentTarget.value);
    else newLLMProfile();
  });
  // 文本/数字输入字段：任意一次 input 事件都表示用户开始编辑，需要钉住表单。
  for (const field of ["llmName", "llmModel", "llmBase", "llmKey", "llmContextWindow", "llmMaxTokens",
    "llmRatePerSecond", "llmRatePerMinute", "llmPriority", "llmSessionHeaderKey", "llmProxy"]) {
    document.addEventListener("input", (event) => {
      if (event.target?.id === field) llmPinned = true;
    });
  }
  // 下拉框与复选框字段：使用 change 事件判断用户修改并钉住表单。
  for (const field of ["llmProvider", "llmEffort", "llmThinking", "llmMaxTokensField", "llmStreaming", "llmPoolExclude"]) {
    document.addEventListener("change", (event) => {
      if (event.target?.id === field) llmPinned = true;
    });
  }
}

/**
 * 路由进入设置页面时调用：立即用当前 store 状态渲染一次。
 * @returns {void}
 */
export function onShow() {
  render(stateData());
}

/**
 * 全局 store 状态更新时调用：根据最新状态重新渲染页面（内部按签名缓存按需更新）。
 * @param {object} state 最新的全局 store 状态。
 * @returns {void}
 */
export function onState(state) {
  render(state);
}
