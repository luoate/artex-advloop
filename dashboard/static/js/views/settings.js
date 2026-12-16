import { api } from "../core/api.js";
import { $, badge, buttonBusy, escapeHtml, selectOptions } from "../core/dom.js";
import { getState, refresh } from "../core/store.js";
import { toast } from "../core/toast.js";

export const id = "settings";

let lastAuthSig = "";
let lastLabSig = "";
let lastCatalogSig = "";
let llmPinned = false;
let llmSaving = false;
let llmTesting = false;
let llmProfiles = [];
let llmProfilesLoaded = false;
let llmProfilesLoading = false;
let llmProfilesAttempted = false;
let llmSelectedProfileId = "";
let lastLLMConnected = false;
const pendingLabActions = new Map();

function stateData() {
  return getState() || {};
}

function renderAuth(state) {
  const artex = state.artex || {};
  const signature = [artex.reachable, artex.connected, artex.initialized, artex.error].join("|");
  if (signature === lastAuthSig) return;
  lastAuthSig = signature;

  if (!artex.reachable) {
    badge("authTag", "不可达", "bad");
    $("authBody").innerHTML = `<div class="hint">无法访问 ${escapeHtml(artex.url || "")}，请确认 ARTEX 容器在运行。</div>`;
    return;
  }
  if (artex.connected) {
    badge("authTag", "已连接", "ok");
    $("authBody").innerHTML = `<div class="hint">已自动连接：<code>${escapeHtml(artex.url)}</code>。凭据保存在本机，重启控制台后会自动登录。</div>`;
    return;
  }
  if (!artex.initialized) {
    badge("authTag", "需初始化", "warn");
    $("authBody").innerHTML = `<div class="hint">ARTEX 尚未初始化。请先打开
      <a href="${escapeHtml(artex.url || "")}/setup" target="_blank" rel="noreferrer">ARTEX 初始化页面</a>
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
      await refresh();
    } catch (cause) {
      toast(cause.message);
    } finally {
      restoreButton();
    }
  });
}

function renderLabs(state) {
  const labs = (state.lab_catalog || []).filter((lab) =>
    lab.catalog_status === "integrated" && lab.can_run
  );
  const running = labs.filter((lab) => lab.running).length;
  $("labTag").textContent = labs.length ? `${running}/${labs.length} 运行` : "无已接入靶场";
  $("labTag").className = "tag " + (running ? "ok" : "");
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
        if (action === "reset" && !window.confirm(`重置 ${lab?.name || labId} 会清空该靶场的实验数据并恢复初始数据，然后重新启动。确定继续吗？`)) return;
        if (pendingLabActions.has(labId)) return;
        pendingLabActions.set(labId, action);
        lastLabSig = "";
        renderLabs(stateData());
        const restoreButton = buttonBusy(button,
          action === "start" ? "启动中…" : action === "stop" ? "关闭中…" : "重置中…");
        try {
          const result = await api(`/api/labs/${labId}/${action}`, { method: "POST" });
          if (!result.ok) throw new Error(result.error || `${labId} 操作失败`);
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
          pendingLabActions.delete(labId);
          restoreButton();
          lastLabSig = "";
          lastCatalogSig = "";
          await refresh();
        }
      });
    });
  }
  renderLabCandidates(state);
}

function labEntryUrl(lab) {
  try {
    const url = new URL(lab.entry_url || "", window.location.href);
    return url.protocol === "http:" || url.protocol === "https:" ? url.href : "";
  } catch {
    return "";
  }
}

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

function llmProfileStatus(message, { error = false, loading = false } = {}) {
  const node = $("llmProfileStatus");
  node.textContent = message;
  node.classList.toggle("text-error", error);
  node.classList.toggle("loading-message", loading);
}

function selectedLLMProfile() {
  return llmProfiles.find(profile => String(profile.id) === String(llmSelectedProfileId)) || null;
}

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
  for (const id of ["llmName", "llmProvider", "llmModel", "llmBase", "llmKey", "llmEffort", "llmThinking",
    "llmContextWindow", "llmMaxTokens", "llmMaxTokensField", "llmStreaming", "llmRatePerSecond",
    "llmRatePerMinute", "llmPriority", "llmSessionHeaderKey", "llmProxy", "llmPoolExclude"]) {
    $(id).disabled = !connected || busy;
  }
  $("llmSave").disabled = !connected || busy;
  $("llmTest").disabled = !connected || busy;
  $("llmKey").placeholder = selected?.key_set
    ? `留空保留已存密钥${selected.api_key_hint ? "（" + selected.api_key_hint + "）" : ""}`
    : "输入 API Key";
  $("llmProxy").placeholder = selected?.proxy_set
    ? "已保存代理；留空保留，输入新值覆盖"
    : "http://127.0.0.1:7890 或 socks5://...";
}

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

async function loadLLMProfiles({ selectedId = null, button = null } = {}) {
  if (llmProfilesLoading) return;
  if (!stateData()?.artex?.connected) {
    llmProfileStatus("连接 ARTEX 后才能读取和切换已保存配置。");
    return;
  }
  llmProfilesLoading = true;
  llmProfilesAttempted = true;
  const restoreButton = button ? buttonBusy(button, "读取中…") : () => {};
  llmProfileStatus("正在读取 ARTEX 中已保存的配置…", { loading: true });
  renderLLMProfileControls(stateData());
  try {
    const response = await api("/api/artex/llm/profiles");
    llmProfiles = Array.isArray(response.profiles) ? response.profiles : [];
    llmProfilesLoaded = true;
    const preferred = selectedId == null ? llmSelectedProfileId : String(selectedId);
    const shouldFill = selectedId != null || !llmPinned || !preferred;
    let profile = llmProfiles.find(item => String(item.id) === preferred);
    if (!profile && !llmPinned) profile = llmProfiles.find(item => item.is_default);
    if (profile) {
      llmSelectedProfileId = String(profile.id);
      if (shouldFill) {
        fillLLMProfile(profile);
        llmPinned = true;
      }
    } else if (preferred && !llmProfiles.some(item => String(item.id) === preferred)) {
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

function renderLLM(state) {
  const artex = state.artex || {};
  const llm = artex.llm || {};
  const connected = Boolean(artex.connected);
  const cached = llm.cached === true;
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
  if (!llmProfilesLoaded && !llmProfilesLoading && !llmProfilesAttempted) void loadLLMProfiles();
}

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

async function saveLLM() {
  if (llmSaving || llmTesting) return;
  const payload = llmPayload();
  payload.id = llmSelectedProfileId ? Number(llmSelectedProfileId) : 0;
  payload.name = $("llmName").value.trim();
  if (!payload.name || !payload.model) {
    toast("请填写配置名称和模型名称。");
    return;
  }
  if (!payload.id && !payload.api_key.trim()) {
    toast("新配置需要填写 API Key。");
    return;
  }
  llmSaving = true;
  const restoreButton = buttonBusy($("llmSave"), "保存中…");
  try {
    const result = await api("/api/artex/llm/profiles", { method: "POST", body: JSON.stringify(payload) });
    $("llmKey").value = "";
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

async function testLLM() {
  if (llmSaving || llmTesting) return;
  const payload = llmPayload();
  const profile = selectedLLMProfile();
  if (!payload.api_key.trim() && !profile?.key_set) {
    toast("请填写 API Key，或选择已保存密钥的配置。");
    return;
  }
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

function render(state) {
  if (!state) return;
  renderAuth(state);
  renderLabs(state);
  renderLLM(state);
}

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
  for (const field of ["llmName", "llmModel", "llmBase", "llmKey", "llmContextWindow", "llmMaxTokens",
    "llmRatePerSecond", "llmRatePerMinute", "llmPriority", "llmSessionHeaderKey", "llmProxy"]) {
    document.addEventListener("input", (event) => {
      if (event.target?.id === field) llmPinned = true;
    });
  }
  for (const field of ["llmProvider", "llmEffort", "llmThinking", "llmMaxTokensField", "llmStreaming", "llmPoolExclude"]) {
    document.addEventListener("change", (event) => {
      if (event.target?.id === field) llmPinned = true;
    });
  }
}

export function onShow() {
  render(stateData());
}

export function onState(state) {
  render(state);
}
