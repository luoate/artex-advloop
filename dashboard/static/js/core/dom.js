export const $ = (id) => document.getElementById(id);
export const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

export function el(tag, value, className) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (value !== undefined && value !== null) node.textContent = String(value);
  return node;
}

export function text(id, value) {
  $(id).textContent = value;
}

export function buttonBusy(button, label = "处理中…") {
  if (!button) return () => {};
  const previousHtml = button.innerHTML;
  const previousDisabled = button.disabled;
  let restored = false;
  button.classList.add("is-loading");
  button.setAttribute("aria-busy", "true");
  button.disabled = true;
  button.textContent = label;
  return () => {
    if (restored) return;
    restored = true;
    button.innerHTML = previousHtml;
    button.disabled = previousDisabled;
    button.classList.remove("is-loading");
    button.removeAttribute("aria-busy");
  };
}

export function badge(id, label, tone = "") {
  const node = $(id);
  node.textContent = label;
  node.className = tone ? `tag ${tone}` : "tag";
}

export function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[char]));
}

export function selectOptions(select, options, fallbackLabel) {
  const values = options.length ? options : [{ id: "", title: fallbackLabel }];
  const next = values.map((item) => item.id + item.title).join("\0");
  const current = [...select.options].map((item) => item.value + item.textContent).join("\0");
  if (current !== next) {
    select.replaceChildren(...values.map(({ id, title }) => new Option(title, id)));
  }
  select.disabled = !options.length;
}

export function count(value) {
  return Number.isFinite(value) ? value.toLocaleString("zh-CN") : "—";
}

export function percent(value) {
  return Number.isFinite(value) ? `${(100 * value).toFixed(2)}%` : "不可计算";
}

export function beijingTime(value) {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  const parts = new Intl.DateTimeFormat("zh-CN", {
    timeZone: "Asia/Shanghai",
    year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit", second: "2-digit",
    hourCycle: "h23",
  }).formatToParts(date);
  const part = (type) => parts.find((item) => item.type === type)?.value || "";
  return `${part("year")}-${part("month")}-${part("day")} ${part("hour")}:${part("minute")}:${part("second")}`;
}

export function beijingLog(line) {
  const match = String(line).match(/^(\d{4}-\d{2}-\d{2}T[^\s]+)\s+(.*)$/);
  return match ? `${beijingTime(match[1])} ${match[2]}` : String(line);
}

export function metricTile(label, value, detail) {
  const tile = el("div", null, "stat");
  tile.append(el("div", label, "k"), el("div", value, "v"), el("div", detail, "s"));
  return tile;
}
