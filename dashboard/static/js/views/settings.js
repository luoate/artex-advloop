import { api } from "../core/api.js";
import { $, badge, buttonBusy, escapeHtml } from "../core/dom.js";
import { getState, refresh } from "../core/store.js";
import { toast } from "../core/toast.js";

export const id = "settings";

let lastAuthSig = "";
let lastLabSig = "";
let lastCatalogSig = "";
let llmPinned = false;
let llmSaving = false;
let llmTesting = false;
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

function renderLLM(state) {
  const artex = state.artex || {};
  const llm = artex.llm || {};
  const connected = Boolean(artex.connected);
  const cached = llm.cached === true;

  if (connected) {
    badge("llmTag", llm.configured ? "已配置" : "未配置", llm.configured ? "ok" : "warn");
  } else {
    badge("llmTag", cached ? "缓存配置" : "待连接", cached ? "warn" : "");
  }
  $("llmSave").disabled = !connected || llmSaving || llmTesting;
  $("llmTest").disabled = !connected || llmSaving || llmTesting;

  if ((llm.configured || cached) && !llmPinned) {
    $("llmModel").value = llm.model || "";
    $("llmProvider").value = llm.provider || "anthropic";
    $("llmBase").value = llm.base_url || "";
    $("llmEffort").value = llm.reasoning_effort || "";
    $("llmThinking").value = llm.thinking_type || "";
  }

  if (!connected) {
    $("llmHint").innerHTML = cached
      ? `ARTEX 当前未连接，显示上次同步的配置：<code>${escapeHtml(llm.provider || "")} / ${escapeHtml(llm.model || "")}</code>。恢复连接后可修改。`
      : "等待 ARTEX 自动连接；连接后会显示当前模型配置。";
    return;
  }
  $("llmHint").innerHTML = llm.configured
    ? `当前：<code>${escapeHtml(llm.provider)} / ${escapeHtml(llm.model)}</code>` +
      (llm.key_set ? "，密钥已保存" : "，密钥未设置") +
      `，思考：${escapeHtml(llm.reasoning_effort || "默认")}`
    : "配置后 ARTEX 引擎才会开始执行任务。<br>Base URL 可只填主机（如 <code>http://192.168.38.36</code>），会自动补 <code>/v1</code>。";
}

function llmPayload() {
  return {
    provider: $("llmProvider").value,
    model: $("llmModel").value,
    base_url: $("llmBase").value,
    api_key: $("llmKey").value,
    reasoning_effort: $("llmEffort").value,
    thinking_type: $("llmThinking").value,
  };
}

async function saveLLM() {
  if (llmSaving || llmTesting) return;
  llmSaving = true;
  const restoreButton = buttonBusy($("llmSave"), "保存中…");
  try {
    await api("/api/artex/llm", { method: "POST", body: JSON.stringify(llmPayload()) });
    $("llmKey").value = "";
    llmPinned = false;
    toast("LLM 配置已保存", true);
    await refresh();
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
  llmTesting = true;
  const button = $("llmTest");
  const restoreButton = buttonBusy(button, "测试中…");
  try {
    const result = await api("/api/artex/llm/test", {
      method: "POST",
      body: JSON.stringify(llmPayload()),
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
  for (const field of ["llmModel", "llmBase", "llmKey"]) {
    document.addEventListener("input", (event) => {
      if (event.target?.id === field) llmPinned = true;
    });
  }
  for (const field of ["llmProvider", "llmEffort", "llmThinking"]) {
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
