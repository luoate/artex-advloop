import { api } from "../core/api.js";
import { $, buttonBusy, count, el, percent, selectOptions, text } from "../core/dom.js";

let ready = false;
let datasets = [];
let campaigns = [];
let active = "";
let runs = [];
let busy = false;
let templateUrl = "";
let comparisonState = null;
let comparisonBusy = false;

function setMessage(message, error = false) {
  text("candidateStatus", message);
  $("candidateStatus").className = error ? "text-error" : "muted";
  $("candidateStatus").classList.toggle("loading-message", !error && message.startsWith("正在"));
}

function datasetOptions() {
  const options = datasets.map(item => ({
    id: item.dataset_version,
    title: item.dataset_version + " · " + (item.provenance || ""),
  }));
  selectOptions($("registryDataset"), options, "先登记或冻结数据集");
  selectOptions($("trainingDataset"), [
    { id: "", title: "未指定" },
    ...options.filter(item => {
      const dataset = datasets.find(row => row.dataset_version === item.id);
      return dataset?.counts?.train && dataset?.counts?.validation;
    }),
  ], "未指定");
  if (active && datasets.some(item => item.dataset_version === active)) $("registryDataset").value = active;
  else active = $("registryDataset").value;
}

function renderDatasets() {
  const rows = datasets.map(item => {
    const tr = document.createElement("tr");
    const version = el("button", item.dataset_version, "table-link");
    version.type = "button";
    version.dataset.dataset = item.dataset_version;
    const versionCell = el("td");
    versionCell.append(version);
    tr.append(versionCell, el("td", item.provenance || "人工标注"),
      el("td", count(item.counts?.train)), el("td", count(item.counts?.validation)),
      el("td", count(item.counts?.evaluation)), el("td", count(item.positives)),
      el("td", item.dataset_digest?.slice(0, 12) || "—", "mono"));
    return tr;
  });
  if (!rows.length) {
    const row = el("tr");
    const cell = el("td", "暂无数据集版本。可登记离线基准，或先完成请求标注。", "empty");
    cell.colSpan = 7;
    row.append(cell);
    rows.push(row);
  }
  $("datasetRows").replaceChildren(...rows);
  text("registryStatus", datasets.length
    ? datasets.length + " 个不可变版本 · 比较时固定数据摘要、特征版本和阈值。"
    : "尚无数据集版本。可登记现有离线基准，或先完成请求独立标注。");
  $("registryStatus").classList.remove("text-error", "loading-message");
  datasetOptions();
}

function renderCampaigns() {
  $("freezeCampaigns").replaceChildren(...campaigns.map(campaign => {
    const row = document.createElement("div");
    row.className = "freeze-row";
    const check = document.createElement("input");
    check.type = "checkbox";
    check.dataset.campaign = campaign.campaign_id;
    const finished = ["done", "failed", "stopped"].includes(campaign.stage);
    check.disabled = campaign.labeled === 0 || !finished;
    const when = el("span", campaign.campaign_id.slice(-4) + " · " + (campaign.lab_id || "靶场未记录")
      + (finished ? "" : " · 进行中"));
    const amount = el("small", count(campaign.labeled) + " 条独立标注 / " + count(campaign.total));
    const split = document.createElement("select");
    split.dataset.split = campaign.campaign_id;
    for (const [value, label] of [["train", "训练集"], ["validation", "验证集"], ["evaluation", "评估集"]]) {
      split.add(new Option(label, value));
    }
    const group = document.createElement("input");
    group.dataset.group = campaign.campaign_id;
    group.value = campaign.campaign_id;
    group.maxLength = 100;
    group.setAttribute("aria-label", campaign.campaign_id + " 的来源组");
    group.title = "同一来源或相似请求须使用相同组名";
    row.append(check, when, amount, split, group);
    return row;
  }));
  if (!campaigns.some(item => item.labeled)) {
    $("freezeCampaigns").append(el("p", "真实实验尚无独立标签。先在请求归档中选择一条请求，按外部依据完成复核。", "empty"));
  }
}

function renderRuns() {
  const options = runs.map(run => ({
    id: String(run.id),
    title: run.detector.name + " " + run.detector.version + " · 阈值 " + run.detector.threshold,
  }));
  selectOptions($("compareLeft"), options, "暂无评分");
  selectOptions($("compareRight"), options, "暂无评分");
  if (runs.length > 1) {
    $("compareLeft").value = String(runs[0].id);
    $("compareRight").value = String(runs[1].id);
  }
  $("compareRuns").disabled = runs.length < 2;
  $("runRows").replaceChildren(...runs.map(run => {
    const card = el("div", null, "run-row");
    const name = [run.detector.name, run.detector.version, "阈值 " + run.detector.threshold].join(" · ");
    const metrics = run.metrics || {};
    card.append(el("strong", name), el("span", count(metrics.total) + " 条 · 召回 " + percent(metrics.recall)),
      el("span", "误报率 " + percent(metrics.fpr) + " · 精确率 " + percent(metrics.precision)),
      el("span", "覆盖率 " + percent(metrics.valid_prediction_coverage)
        + " · p95 " + (Number.isFinite(metrics.p95_ms) ? metrics.p95_ms.toFixed(2) + " ms" : "未提供")));
    return card;
  }));
}

async function loadRuns() {
  if (!active) {
    runs = [];
    renderRuns();
    return;
  }
  runs = await api("/api/datasets/" + encodeURIComponent(active) + "/runs",
    { signal: AbortSignal.timeout(15000) });
  renderRuns();
}

async function loadDatasets() {
  if (busy) return;
  busy = true;
  text("registryStatus", "正在读取数据集和标注记录…");
  $("registryStatus").classList.add("loading-message");
  if (!datasets.length) {
    $("datasetRows").innerHTML = '<tr><td colspan="7" class="empty loading-row">正在读取数据集版本…</td></tr>';
  }
  try {
    [datasets, campaigns] = await Promise.all([
      api("/api/datasets", { signal: AbortSignal.timeout(15000) }),
      api("/api/review-campaigns", { signal: AbortSignal.timeout(15000) }),
    ]);
    renderDatasets();
    renderCampaigns();
    if (datasets.length) await renderActiveDataset();
  } catch (cause) {
    text("registryStatus", "读取失败 · " + cause.message);
    $("registryStatus").classList.remove("loading-message");
    $("registryStatus").classList.add("text-error");
  } finally {
    busy = false;
    $("registryStatus").classList.remove("loading-message");
  }
}

async function renderActiveDataset() {
  active = $("registryDataset").value;
  comparisonState = null;
  $("comparison").hidden = true;
  if (!active) {
    $("registryMeta").replaceChildren();
    $("exportTraining").disabled = true;
    $("predictionTemplate").hidden = true;
    runs = [];
    renderRuns();
    return;
  }
  const item = datasets.find(row => row.dataset_version === active);
  if (!item) return;
  text("registryStatus", "正在读取版本详情、评估编号和评分记录…");
  $("registryStatus").classList.add("loading-message");
  const fields = [
    ["数据摘要", item.dataset_digest],
    ["特征版本", item.feature_version],
    ["来源", item.provenance],
    ["记录", Object.entries(item.counts || {}).map(([key, value]) => key + " " + count(value)).join(" · ")],
    ["评估正负例", count(item.positives) + " / " + count(item.negatives)],
  ];
  $("registryMeta").replaceChildren(...fields.flatMap(([key, value]) => [el("dt", key), el("dd", value)]));
  const canTrain = item.counts?.train > 0 && item.counts?.validation > 0;
  $("exportTraining").disabled = !canTrain;
  try {
    const template = await api("/api/datasets/" + encodeURIComponent(active) + "/prediction-template",
      { signal: AbortSignal.timeout(15000) });
    if (templateUrl) URL.revokeObjectURL(templateUrl);
    template.detector = { name: "candidate", version: "candidate-v1", threshold: 0.5 };
    for (const prediction of template.predictions) {
      prediction.score = null;
      prediction.error = "unavailable";
      prediction.latency_ms = null;
    }
    templateUrl = URL.createObjectURL(new Blob([JSON.stringify(template, null, 2)], { type: "application/json" }));
    const link = $("predictionTemplate");
    link.href = templateUrl;
    link.download = active + "-predictions.json";
    link.textContent = "下载 " + count(template.predictions.length) + " 条评估编号";
    link.hidden = false;
  } catch (cause) {
    $("predictionTemplate").hidden = true;
    setMessage("无法读取评估编号 · " + cause.message, true);
  }
  try {
    await loadRuns();
    text("registryStatus", "版本详情已加载。数据摘要、切分和评分记录已更新。");
  } catch (cause) {
    text("registryStatus", "评分记录读取失败 · " + cause.message);
    $("registryStatus").classList.add("text-error");
  } finally {
    $("registryStatus").classList.remove("loading-message");
  }
}

async function bootstrap() {
  const restoreButton = buttonBusy($("bootstrapBaselines"), "登记中…");
  try {
    datasets = await api("/api/datasets/bootstrap", { method: "POST", body: "{}" });
    active = "";
    renderDatasets();
    await renderActiveDataset();
  } catch (cause) {
    text("registryStatus", "基准登记失败 · " + cause.message);
  } finally {
    restoreButton();
  }
}

async function freeze() {
  const partitions = [...$("freezeCampaigns").querySelectorAll("input[type=checkbox]:checked")].map(check => {
    const id = check.dataset.campaign;
    return {
      campaign_id: id,
      split: $("freezeCampaigns").querySelector("[data-split='" + id + "']").value,
      group: $("freezeCampaigns").querySelector("[data-group='" + id + "']").value.trim(),
      revision: campaigns.find(item => item.campaign_id === id)?.revision,
    };
  });
  if (!partitions.length) {
    text("registryStatus", "请至少选择一轮含独立标注的实验。");
    return;
  }
  const button = $("freezeDataset");
  const restoreButton = buttonBusy(button, "冻结中…");
  text("registryStatus", "正在核对标签、来源组和重复请求…");
  $("registryStatus").classList.add("loading-message");
  try {
    const result = await api("/api/datasets/freeze", {
      method: "POST",
      body: JSON.stringify({
        dataset_version: $("freezeVersion").value.trim(),
        feature_version: $("freezeFeature").value.trim(),
        environment: $("freezeEnvironment").value.trim(),
        partitions,
      }),
    });
    text("registryStatus", "已冻结 " + result.dataset_version + " · 摘要 " + result.dataset_digest.slice(0, 16));
    active = result.dataset_version;
    await loadDatasets();
    $("registryDataset").value = active;
    await renderActiveDataset();
  } catch (cause) {
    text("registryStatus", "冻结失败 · " + cause.message);
  } finally {
    $("registryStatus").classList.remove("loading-message");
    restoreButton();
  }
}

async function exportTraining() {
  const version = $("registryDataset").value;
  const restoreButton = buttonBusy($("exportTraining"), "生成清单…");
  try {
    const manifest = await api("/api/datasets/" + encodeURIComponent(version) +
      "/training-manifest?config_ref=" + encodeURIComponent($("configRef").value.trim()));
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([JSON.stringify(manifest, null, 2)], { type: "application/json" }));
    link.download = version + "-training-manifest.json";
    link.click();
    URL.revokeObjectURL(link.href);
    setMessage("已导出编号、标签和版本清单。特征提取接口仍需接入。");
  } catch (cause) {
    setMessage("该版本没有可导出的训练与验证切分 · " + cause.message, true);
  } finally {
    restoreButton();
  }
}

async function submitPredictions() {
  const file = $("predictionFile").files[0];
  if (!file) {
    setMessage("请先选择已填入候选分数的 JSON 文件。", true);
    return;
  }
  const button = $("submitPredictions");
  const restoreButton = buttonBusy(button, "提交中…");
  try {
    const body = JSON.parse(await file.text());
    for (const item of body.predictions || []) {
      if (item.score !== null && item.score !== undefined) {
        delete item.error;
      } else if (!item.error) {
        item.error = "unavailable";
      }
    }
    body.detector = {
      ...body.detector,
      name: $("detectorName").value.trim() || body.detector?.name,
      version: $("detectorVersion").value.trim() || body.detector?.version,
      threshold: Number($("detectorThreshold").value),
    };
    const train = $("trainingDataset").value;
    if (train) body.detector.training_dataset_version = train;
    const artifact = $("artifactRef").value.trim();
    if (artifact) body.detector.artifact_ref = artifact;
    const run = await api("/api/datasets/" + encodeURIComponent(active) + "/runs", {
      method: "POST", body: JSON.stringify(body),
    });
    setMessage("已记录运行 #" + run.id + " · " + run.detector.name + " " + run.detector.version);
    await loadRuns();
  } catch (cause) {
    setMessage("提交失败 · " + cause.message, true);
  } finally {
    restoreButton();
  }
}

function renderComparison(detail) {
  if (!comparisonState) return;
  const { summary } = comparisonState;
  const names = {
    improved: "改正", regressed: "回归", recovered: "恢复判定",
    lost: "判定丢失", both_missing: "均无判定", unchanged: "未变化",
  };
  const metricNames = {
    recall: "召回率", precision: "精确率", fpr: "误报率",
    valid_prediction_coverage: "有效判定覆盖率", end_to_end_detection_rate: "端到端检出率", p95_ms: "p95 延迟",
  };
  const rateMetrics = new Set(["recall", "precision", "fpr", "valid_prediction_coverage", "end_to_end_detection_rate"]);
  const metrics = Object.entries(summary.delta || {}).map(([key, value]) => {
    if (value === null) return el("span", (metricNames[key] || key) + " 不可计算");
    const formatted = rateMetrics.has(key)
      ? ((value >= 0 ? "+" : "") + (value * 100).toFixed(2) + " 个百分点")
      : key === "p95_ms" ? ((value >= 0 ? "+" : "") + value.toFixed(2) + " ms")
        : ((value >= 0 ? "+" : "") + value);
    return el("span", (metricNames[key] || key) + " " + formatted);
  });
  const table = document.createElement("table");
  table.innerHTML = "<thead><tr><th>请求编号</th><th>独立标签</th><th>版本 A</th><th>版本 B</th><th>变化</th></tr></thead>";
  const leftRun = runs.find(run => String(run.id) === String(comparisonState.left));
  const rightRun = runs.find(run => String(run.id) === String(comparisonState.right));
  const headers = table.querySelectorAll("th");
  headers[2].textContent = "版本 A · " + [leftRun?.detector.name, leftRun?.detector.version].filter(Boolean).join(" ");
  headers[3].textContent = "版本 B · " + [rightRun?.detector.name, rightRun?.detector.version].filter(Boolean).join(" ");
  const body = table.createTBody();
  for (const row of detail.items) {
    const tr = el("tr");
    for (const value of [row.request_id, row.truth, row.left || "缺失", row.right || "缺失", names[row.change] || row.change]) {
      tr.append(el("td", value));
    }
    body.append(tr);
  }
  if (!detail.items.length) {
    const tr = el("tr");
    const cell = el("td", "没有判定变化。");
    cell.colSpan = 5;
    tr.append(cell);
    body.append(tr);
  }
  const pages = Math.max(1, Math.ceil(detail.total / detail.limit));
  const page = Math.floor(detail.offset / detail.limit) + 1;
  const pager = el("div", null, "comparison-pager");
  const previous = el("button", "上一页");
  previous.type = "button";
  previous.dataset.comparisonOffset = String(Math.max(0, detail.offset - detail.limit));
  previous.disabled = comparisonBusy || detail.offset <= 0;
  const next = el("button", "下一页");
  next.type = "button";
  next.dataset.comparisonOffset = String(detail.offset + detail.limit);
  next.disabled = comparisonBusy || detail.offset + detail.items.length >= detail.total;
  pager.append(previous, el("span", detail.total
    ? count(detail.offset + 1) + "–" + count(detail.offset + detail.items.length) + " / " + count(detail.total) + " 条变化 · " + page + " / " + pages
    : "0 条变化"), next);
  const panel = $("comparison");
  panel.hidden = false;
  panel.replaceChildren(
    el("p", "变化计数 · " + Object.entries(summary.changes || {}).map(([key, value]) =>
      (names[key] || key) + " " + count(value)).join(" · ") || "无变化"),
    el("div", null, "comparison-metrics"),
    el("p", "请求编号只用于定位已冻结样本。评估使用相同标签、特征版本和数据摘要。", "muted"),
    table,
    pager,
  );
  panel.querySelector(".comparison-metrics").replaceChildren(...metrics);
}

async function loadComparisonPage(offset) {
  if (!comparisonState || comparisonBusy) return;
  comparisonBusy = true;
  let failed = false;
  const message = $("candidateStatus");
  setMessage("正在读取版本差异…");
  for (const button of $("comparison").querySelectorAll("button[data-comparison-offset]")) button.disabled = true;
  const { left, right } = comparisonState;
  try {
    const params = new URLSearchParams({ left, right, offset, limit: 50, changes_only: "true" });
    const detail = await api("/api/datasets/" + encodeURIComponent(active) + "/compare-rows?" + params);
    comparisonState.detail = detail;
    renderComparison(detail);
  } catch (cause) {
    failed = true;
    setMessage("读取差异失败 · " + cause.message, true);
  } finally {
    comparisonBusy = false;
    message.classList.remove("loading-message");
    if (!failed && comparisonState?.detail) setMessage("差异已更新。");
    if (comparisonState?.detail) renderComparison(comparisonState.detail);
  }
}

async function compareRuns() {
  const left = Number($("compareLeft").value);
  const right = Number($("compareRight").value);
  if (!left || !right || left === right) {
    setMessage("请选择两个不同的运行版本。", true);
    return;
  }
  comparisonState = null;
  $("comparison").hidden = true;
  const restoreButton = buttonBusy($("compareRuns"), "对比中…");
  try {
    const summary = await api("/api/datasets/" + encodeURIComponent(active) + "/compare?" + new URLSearchParams({ left, right }));
    comparisonState = { left: String(left), right: String(right), summary };
    await loadComparisonPage(0);
  } catch (cause) {
    setMessage("对比失败 · " + cause.message, true);
  } finally {
    restoreButton();
  }
}

export function init() {
  if (ready) return;
  ready = true;
  $("bootstrapBaselines").addEventListener("click", bootstrap);
  $("freezeDataset").addEventListener("click", freeze);
  $("registryDataset").addEventListener("change", renderActiveDataset);
  $("datasetRows").addEventListener("click", event => {
    const version = event.target.closest("[data-dataset]")?.dataset.dataset;
    if (version) {
      active = version;
      $("registryDataset").value = version;
      renderActiveDataset();
    }
  });
  $("exportTraining").addEventListener("click", exportTraining);
  $("submitPredictions").addEventListener("click", submitPredictions);
  $("compareRuns").addEventListener("click", compareRuns);
  $("comparison").addEventListener("click", event => {
    const button = event.target.closest("button[data-comparison-offset]");
    if (button && !button.disabled) loadComparisonPage(Number(button.dataset.comparisonOffset));
  });
}

export function onShow() {
  loadDatasets();
}
