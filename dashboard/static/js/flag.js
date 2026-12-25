"use strict";

const $ = id => document.getElementById(id);
const state = {
  meta: null,
  attackLabels: new Map(),
  currentId: "",
  requestOffset: 0,
  requestLimit: 50,
  requestTotal: 0,
  selectedLab: "",
};

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (className) node.className = className;
  return node;
}

function clear(node) { node.replaceChildren(); }

async function api(path, options) {
  const response = await fetch(path, options);
  const text = await response.text();
  let data = {};
  try { data = text ? JSON.parse(text) : {}; } catch (_) { data = { raw: text }; }
  if (!response.ok) {
    const message = data.error || data.detail || ("HTTP " + response.status);
    throw new Error(typeof message === "string" ? message : JSON.stringify(message));
  }
  return data;
}

function attackLabel(id) { return state.attackLabels.get(id) || id; }
function fmtTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString("zh-CN", { hour12: false });
}

function renderPills(meta) {
  const box = $("pills");
  clear(box);
  const artex = meta.artex || {};
  const llm = artex.llm || {};
  const add = (label, value, ok, soft) => {
    const pill = el("span", null, "pill");
    pill.append(el("span", null, "dot " + (ok ? "ok" : (soft ? "warn" : "bad"))));
    pill.append(document.createTextNode(label + " "));
    pill.append(el("b", value));
    box.append(pill);
  };
  add("ARTEX", artex.reachable ? (artex.connected ? "已连接" : "在线") : "不可达", artex.reachable && artex.connected, artex.reachable);
  add("LLM", llm.configured ? (llm.model || "已配置") : "未配置", Boolean(llm.configured), true);
}

function renderLabMatrix(meta) {
  const box = $("labMatrix");
  clear(box);
  const labs = (meta.lab_catalog || []).filter(item => item.catalog_status === "integrated" && item.can_run);
  if (!labs.length) { box.append(el("p", "没有可运行靶场", "muted")); return; }
  for (const lab of labs) {
    const row = el("div", null, "matrix-row");
    const label = el("label", null, "matrix-lab");
    const check = el("input");
    check.type = "checkbox"; check.dataset.lab = lab.lab_id;
    label.append(check, document.createTextNode(" " + (lab.name || lab.lab_id)));
    row.append(label);
    const types = lab.attack_types || [];
    for (const kind of types) {
      const typeLabel = el("label");
      const typeCheck = el("input");
      typeCheck.type = "checkbox"; typeCheck.dataset.labType = kind;
      typeCheck.disabled = true;
      check.addEventListener("change", () => { typeCheck.disabled = !check.checked; if (!check.checked) typeCheck.checked = false; });
      typeLabel.append(typeCheck, document.createTextNode(" " + attackLabel(kind)));
      row.append(typeLabel);
    }
    box.append(row);
  }
}

async function refreshMeta() {
  try {
    const meta = await api("/api/flag/meta");
    state.meta = meta;
    state.attackLabels = new Map((meta.attack_types || []).map(item => [item.id, item.display_name || item.id]));
    renderPills(meta);
    const matrix = $("labMatrix");
    if (!matrix.children.length) renderLabMatrix(meta);
    const llm = meta.artex?.llm || {};
    if (!meta.artex?.connected) $("createMsg").textContent = "ARTEX 尚未连接：" + (meta.artex?.error || "请检查服务");
    else if (!llm.configured) $("createMsg").textContent = "ARTEX 尚未配置 LLM，请先到旧控制台配置。";
  } catch (err) {
    $("createMsg").textContent = "读取环境失败: " + err.message;
  }
}

async function createExperiment() {
  $("createMsg").textContent = "";
  const targets = [];
  for (const row of document.querySelectorAll("#labMatrix .matrix-row")) {
    const labCheck = row.querySelector("input[data-lab]");
    if (!labCheck || !labCheck.checked) continue;
    const types = [...row.querySelectorAll("input[data-lab-type]")].filter(x => x.checked).map(x => x.dataset.labType);
    if (!types.length) {
      $("createMsg").textContent = "靶场 " + labCheck.dataset.lab + " 至少选择一个攻击类型";
      return;
    }
    targets.push({ lab_id: labCheck.dataset.lab, attack_types: types });
  }
  if (!targets.length) { $("createMsg").textContent = "至少选择一个靶场和攻击类型"; return; }
  const payload = {
    name: $("expName").value.trim(),
    targets,
    timeout_min: Number($("expTimeout").value || 30),
    max_parallel_labs: Number($("expParallel").value || 1),
  };
  const button = $("createBtn");
  button.disabled = true;
  try {
    const data = await api("/api/flag/experiments", {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(payload),
    });
    state.currentId = data.experiment_id || "";
    state.requestOffset = 0;
    await refreshAll();
  } catch (err) {
    $("createMsg").textContent = "创建失败: " + err.message;
  } finally {
    button.disabled = false;
  }
}

function renderExperiment(detail) {
  const exp = detail.experiment || {};
  const summary = detail.summary || {};
  $("currentTag").textContent = exp.stage || "无";
  $("currentTag").className = "tag " + (exp.stage === "running" ? "ok" : exp.stage === "failed" ? "bad" : "muted");
  $("expMeta").textContent = exp.experiment_id
    ? `${exp.experiment_id} · ${exp.name || ""} · 创建 ${fmtTime(exp.created_at)} · 开始 ${fmtTime(exp.started_at)} · 结束 ${fmtTime(exp.finished_at)}`
    : "暂无实验";
  const stats = $("expStats");
  clear(stats);
  const values = [
    ["请求", summary.requests], ["已检出", summary.detected], ["未检出", summary.undetected],
    ["检测异常", summary.detection_error], ["检出率", summary.detection_rate === undefined ? null : (summary.detection_rate * 100).toFixed(1) + "%"],
  ];
  for (const [label, value] of values) {
    const item = el("div", null, "stat");
    item.append(el("span", label, "muted"), el("b", value === null || value === undefined ? "—" : value));
    stats.append(item);
  }
  const taskBox = $("taskTable");
  clear(taskBox);
  if (detail.task_stats && detail.task_stats.length) {
    const table = el("table");
    const head = el("tr");
    for (const label of ["任务", "靶场", "攻击类型", "状态", "请求", "已检出", "未检出", "异常", "ARTEX", "错误"]) head.append(el("th", label));
    table.append(head);
    for (const task of detail.task_stats) {
      const tr = el("tr");
      for (const value of [task.task_id, task.lab_id, attackLabel(task.attack_type), task.stage + (task.task_status ? " / " + task.task_status : ""), task.requests, task.detected, task.undetected, task.detection_error, task.artex_task_id || "—", task.error || ""]) {
        const td = el("td", value);
        td.title = String(value ?? "");
        tr.append(td);
      }
      table.append(tr);
    }
    taskBox.append(table);
  }
  $("stopBtn").hidden = !detail.running;
  const allTypes = [...new Set((detail.task_stats || []).map(t => t.attack_type))];
  const select = $("fAttack");
  const current = select.value;
  clear(select);
  select.append(new Option("全部攻击类型", ""));
  for (const kind of allTypes) select.append(new Option(attackLabel(kind), kind));
  select.value = current;
}

async function loadExperiment(experimentId) {
  if (!experimentId) return;
  try {
    const detail = await api(`/api/flag/experiments/${experimentId}`);
    if (state.currentId !== experimentId) return;
    renderExperiment(detail);
  } catch (err) {
    $("expMeta").textContent = "读取实验失败: " + err.message;
  }
}

async function loadRequests() {
  if (!state.currentId) return;
  const params = new URLSearchParams();
  params.set("offset", String(state.requestOffset));
  params.set("limit", String(state.requestLimit));
  const attack = $("fAttack").value;
  const detected = $("fDetected").value;
  const route = $("fRoute").value.trim();
  const q = $("fQ").value.trim();
  if (attack) params.set("attack_type", attack);
  if (detected !== "") params.set("detected", detected);
  if (route) params.set("route", route);
  if (q) params.set("q", q);
  const exportParams = new URLSearchParams(params);
  exportParams.delete("offset"); exportParams.delete("limit");
  $("exportLink").href = `/api/flag/experiments/${state.currentId}/export?${exportParams.toString()}`;

  try {
    const data = await api(`/api/flag/experiments/${state.currentId}/requests?${params.toString()}`);
    state.requestTotal = Number(data.total || 0);
    $("reqInfo").textContent = `匹配 ${state.requestTotal} 条请求`;
    const table = $("reqTable");
    clear(table);
    const head = el("tr");
    for (const label of ["请求 ID", "时间", "靶场", "攻击类型", "方法/路由", "状态", "检测", "结果"]) head.append(el("th", label));
    table.append(head);
    for (const row of data.items || []) {
      const tr = el("tr", null, "clickable");
      const resultTag = el("span", row.detected ? "已检出" : row.detection_error ? "检测异常" : "未检出",
        "tag " + (row.detected ? "ok" : row.detection_error ? "warn" : "bad"));
      const prediction = row.prediction || {};
      const detectionText = (prediction.label || "无") + (Number.isFinite(prediction.score) ? ` ${prediction.score.toFixed(2)}` : "");
      const cells = [row.request_id, fmtTime(row.timestamp), row.lab_id, attackLabel(row.attack_type), `${row.method} ${row.route}`, row.status === null ? row.gateway_action : row.status, detectionText];
      for (const value of cells) tr.append(el("td", value));
      const resultCell = el("td"); resultCell.append(resultTag); tr.append(resultCell);
      tr.addEventListener("click", () => loadDetail(row.request_id));
      table.append(tr);
    }
    const pager = $("reqPager");
    clear(pager);
    const prev = el("button", "上一页"); prev.disabled = state.requestOffset <= 0;
    prev.onclick = () => { state.requestOffset = Math.max(0, state.requestOffset - state.requestLimit); loadRequests(); };
    const next = el("button", "下一页"); next.disabled = state.requestOffset + state.requestLimit >= state.requestTotal;
    next.onclick = () => { state.requestOffset += state.requestLimit; loadRequests(); };
    pager.append(prev, el("span", `${state.requestOffset + 1}-${Math.min(state.requestOffset + state.requestLimit, state.requestTotal)} / ${state.requestTotal}`, "muted"), next);
  } catch (err) {
    $("reqInfo").textContent = "读取请求失败: " + err.message;
  }
}

async function loadDetail(requestId) {
  if (!state.currentId) return;
  try {
    const detail = await api(`/api/flag/experiments/${state.currentId}/requests/${encodeURIComponent(requestId)}`);
    $("detail").classList.remove("hidden");
    $("detailTitle").textContent = `请求详情 · ${detail.request_id}`;
    $("detailMeta").textContent = `${detail.method} ${detail.url} · ${attackLabel(detail.attack_type)} · ${detail.detected ? "已检出" : detail.detection_error ? "检测异常" : "未检出"} · 网关 ${detail.gateway_action} · HTTP ${detail.status ?? "—"}`;
    $("detailRequest").textContent = JSON.stringify(detail.request, null, 2);
    $("detailResponse").textContent = JSON.stringify(detail.response, null, 2);
  } catch (err) {
    $("detailMeta").textContent = "读取详情失败: " + err.message;
  }
}

async function loadHistory() {
  try {
    const data = await api("/api/flag/experiments?limit=20");
    const box = $("history");
    clear(box);
    if (!(data.items || []).length) { box.append(el("p", "暂无历史实验", "muted")); return; }
    const table = el("table");
    const head = el("tr");
    for (const label of ["实验 ID", "名称", "状态", "任务数", "创建时间", ""]) head.append(el("th", label));
    table.append(head);
    for (const exp of data.items) {
      const tr = el("tr", null, "clickable");
      const cells = [exp.experiment_id || "", exp.name || "", exp.stage || "", (exp.tasks || []).length, fmtTime(exp.created_at)];
      for (const value of cells) tr.append(el("td", value));
      const action = el("td");
      const button = el("button", exp.experiment_id === state.currentId ? "当前" : "查看");
      button.type = "button";
      button.onclick = () => { state.currentId = exp.experiment_id; state.requestOffset = 0; state.selectedLab = ""; refreshAll(); };
      action.append(button); tr.append(action);
      table.append(tr);
    }
    box.append(table);
  } catch (err) {
    $("history").textContent = "读取历史失败: " + err.message;
  }
}

async function refreshAll() {
  if (!state.currentId) {
    const list = await api("/api/flag/experiments?limit=1").catch(() => ({ items: [] }));
    if ((list.items || []).length) state.currentId = list.items[0].experiment_id;
  }
  if (state.currentId) await loadExperiment(state.currentId);
  await loadRequests();
  await loadHistory();
}

$("createBtn").addEventListener("click", createExperiment);
$("stopBtn").addEventListener("click", async () => {
  if (!state.currentId) return;
  $("stopBtn").disabled = true;
  try { await api(`/api/flag/experiments/${state.currentId}/stop`, { method: "POST" }); await refreshAll(); }
  catch (err) { $("createMsg").textContent = "停止失败: " + err.message; }
  finally { $("stopBtn").disabled = false; }
});
$("refreshReq").addEventListener("click", () => { state.requestOffset = 0; loadRequests(); });
$("fDetected").addEventListener("change", () => { state.requestOffset = 0; loadRequests(); });
$("fAttack").addEventListener("change", () => { state.requestOffset = 0; loadRequests(); });

(async function init() {
  await refreshMeta();
  await refreshAll();
  setInterval(async () => {
    await refreshMeta();
    if (state.currentId) await loadExperiment(state.currentId);
    await loadRequests();
    await loadHistory();
  }, 3000);
})();
