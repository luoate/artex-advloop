import { api } from "../core/api.js";
import { $, buttonBusy, count, el, metricTile, percent, selectOptions, text } from "../core/dom.js";
import * as datasets from "./datasets.js";

export const id = "reports";

let reports = [];
let loading = false;
let activeTab = "metrics";
const positions = {
  query: "Query", "body-form": "表单", "body-json": "JSON", body: "请求正文",
  header: "请求头", no_candidates: "无候选项",
};

function ratio(hit, other, missing) {
  if (!Number.isInteger(hit) || !Number.isInteger(other)) return "数据缺失";
  return hit + other ? count(hit) + " / " + count(hit + other) : missing;
}

function status(message, retry = false) {
  $("reportContent").hidden = true;
  $("reportStatus").hidden = false;
  text("reportMessage", message);
  $("reportMessage").classList.toggle("loading-message", message.startsWith("正在"));
  $("reportRetry").hidden = !retry;
}

function matrixRow(label, entries) {
  const tr = el("tr");
  const title = el("th", label);
  title.scope = "row";
  tr.append(title);
  for (const [value, name, error] of entries) {
    const cell = el("td", null, error ? "incorrect" : "correct");
    cell.append(el("strong", count(value)), el("span", name));
    tr.append(cell);
  }
  return tr;
}

function renderReport() {
  const report = reports.find(item => item.id === $("reportSelect").value);
  if (report?.status !== "available") {
    status(report?.status === "invalid" ? "报告格式不完整或计数异常。" : "该评估集暂无报告。", true);
    return;
  }
  const detector = report.detector || {};
  const data = report.detection;
  const provenance = {
    regression_usage_history_unverified: "回归样本 · 使用历史待核实",
    provisional_usage_history_unverified: "暂定文本基准 · 使用历史待核实",
  }[report.dataset_status];
  text("reportMeta", [
    [detector.name, detector.version].filter(Boolean).join(" "),
    Number.isFinite(detector.threshold) ? "阈值 " + detector.threshold.toFixed(2) : "",
    provenance,
  ].filter(Boolean).join(" · "));
  $("reportStats").replaceChildren(
    metricTile("已评分样本", count(data.total), "共 " + count(report.samples) + " 条归档记录"),
    metricTile("召回率", percent(data.recall), ratio(data.tp, data.fn, "无已评分正例")),
    metricTile("误报率", percent(data.fpr), ratio(data.fp, data.tn, "无已评分负例")),
    metricTile("精确率", percent(data.precision), ratio(data.tp, data.fp, "无预测正例")),
  );
  $("matrixRows").replaceChildren(
    matrixRow("正例", [[data.tp, "TP · 检出"], [data.fn, "FN · 漏报", true]]),
    matrixRow("负例", [[data.fp, "FP · 误报", true], [data.tn, "TN · 正确排除"]]),
  );
  const known = data.known_labels;
  const hasLabels = Number.isInteger(known);
  text("coverageLabel", "有效判定覆盖率 " + percent(data.valid_prediction_coverage));
  const fields = [
    ["评估集总量", report.samples], ["独立标签", known],
    ["待标注", hasLabels ? report.samples - known : null],
    ["判定缺失或失败", hasLabels ? known - data.total : null],
  ];
  $("reportScope").replaceChildren(...fields.flatMap(([key, value]) => [el("dt", key), el("dd", count(value))]));
  text("reportScopeNote", "矩阵仅统计有独立标签且判定有效的记录。覆盖率以已有独立标签的记录为分母。");
  const groups = Object.entries(report.by_location || {});
  $("reportPositions").hidden = !groups.length;
  $("reportRows").replaceChildren(...groups.map(([position, row]) => {
    const tr = el("tr");
    tr.append(el("td", positions[position] || position),
      el("td", ratio(row.tp, row.fn, "不可计算（无正例）")),
      el("td", ratio(row.fp, row.tn, "不可计算（无负例）")));
    return tr;
  }));
  $("reportContent").hidden = false;
  $("reportStatus").hidden = true;
}

async function loadReports(retryButton = null) {
  if (loading) return;
  loading = true;
  const restoreButton = retryButton ? buttonBusy(retryButton, "读取中…") : () => {};
  const selected = $("reportSelect").value;
  $("reportSelect").disabled = true;
  status("正在读取报告…");
  try {
    reports = await api("/api/evaluation-reports", { signal: AbortSignal.timeout(15000) });
    selectOptions($("reportSelect"), reports, "暂无报告");
    if (reports.some(item => item.id === selected)) $("reportSelect").value = selected;
    renderReport();
  } catch (cause) {
    status("报告读取失败 · " + cause.message, true);
  } finally {
    loading = false;
    $("reportSelect").disabled = reports.length === 0;
    restoreButton();
  }
}

function setTab(tab) {
  activeTab = tab;
  const showingDatasets = tab === "datasets";
  $("reportPane").hidden = showingDatasets;
  $("datasetPane").hidden = !showingDatasets;
  $("reportSelect").closest("label").hidden = showingDatasets;
  $("metricsTab").setAttribute("aria-selected", String(!showingDatasets));
  $("datasetTab").setAttribute("aria-selected", String(showingDatasets));
  if (showingDatasets) datasets.onShow();
  else loadReports();
}

export function init() {
  datasets.init();
  $("reportSelect").addEventListener("change", renderReport);
  $("reportRetry").addEventListener("click", event => loadReports(event.currentTarget));
  $("metricsTab").addEventListener("click", () => setTab("metrics"));
  $("datasetTab").addEventListener("click", () => setTab("datasets"));
}

export function onShow() {
  if (activeTab === "datasets") datasets.onShow();
  else loadReports();
}
