/*
 * 模块：dashboard/static/js/core/dom.js
 * 职责：提供轻量 DOM 操作与格式化工具，供所有页面视图复用。包括按 id/选择器查询、安全创建元素与文本节点、
 *       按钮加载态管理、状态标签设置、表单字段预处理、HTML 转义、下拉选项去重更新、数字/百分比格式化、
 *       北京时间解析与格式化（带缓存），以及统计瓦片构造。
 * 安全约定：普通文本写入优先使用 textContent（el/text 辅助函数）；仅在必须拼接 HTML 时使用 escapeHtml 转义。
 */

/**
 * 按元素 id 查找节点，等价于 document.getElementById。
 * @param {string} id 元素 id。
 * @returns {HTMLElement|null} 匹配元素；不存在时返回 null。
 */
// 按 ID 或 CSS 选择器查找元素，双美元函数返回普通数组。
export const $ = (id) => document.getElementById(id);

/**
 * 在指定根节点下按 CSS 选择器查询全部元素，并展开为普通数组便于使用数组方法。
 * @param {string} selector CSS 选择器。
 * @param {ParentNode} [root=document] 查询根节点。
 * @returns {Element[]} 匹配到的元素数组。
 */
export const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

/**
 * 创建一个带可选类名和文本内容的元素。
 * @param {string} tag HTML 标签名。
 * @param {string|number|null|undefined} value 文本内容；null/undefined 时不设置文本。
 * @param {string} [className] 要设置的 className。
 * @returns {HTMLElement} 新建元素。
 */
export function el(tag, value, className) {
  // 使用 textContent 写入文本，避免把数据解释为 HTML。
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (value !== undefined && value !== null) node.textContent = String(value);
  return node;
}

/**
 * 按 id 直接设置元素文本内容。
 * @param {string} id 目标元素 id。
 * @param {string} value 要写入的文本（由 textContent 自动按纯文本处理）。
 * @returns {void}
 */
export function text(id, value) {
  $(id).textContent = value;
}

/**
 * 将按钮切换为“加载中”状态并禁用点击，返回一个幂等的恢复函数。
 * 副作用：保存并覆盖 innerHTML，修改 disabled、classList（is-loading）与 aria-busy；
 * 恢复函数会把按钮还原到调用前的 HTML 与禁用状态，重复调用只生效一次。
 * @param {HTMLButtonElement|null} button 目标按钮；为空时返回空操作函数。
 * @param {string} [label="处理中…"] 加载期间显示的文本。
 * @returns {() => void} 恢复按钮原状的回调，适合放在 finally 中执行。
 */
export function buttonBusy(button, label = "处理中…") {
  // 保存按钮原始内容和禁用状态，返回可重复调用的恢复函数。
  if (!button) return () => {};
  const previousHtml = button.innerHTML;
  const previousDisabled = button.disabled;
  let restored = false;
  button.classList.add("is-loading");
  button.setAttribute("aria-busy", "true");
  // 同时更新可访问性状态和点击状态，避免操作尚未完成时重复提交。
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

/**
 * 设置状态标签元素的文本与色调类名（tag 或 tag ok/bad/warn）。
 * @param {string} id 标签元素 id。
 * @param {string} label 显示文本。
 * @param {string} [tone=""] 色调修饰类；为空时仅保留基础 "tag" 类。
 * @returns {void}
 */
export function badge(id, label, tone = "") {
  // 使用统一的标签类显示状态，tone 用于选择对应的视觉样式。
  const node = $(id);
  node.textContent = label;
  node.className = tone ? `tag ${tone}` : "tag";
}

/**
 * 批量为表单控件补齐默认属性，避免浏览器自动填充干扰控制台输入。
 * 规则：缺少 name 且存在 id 时令 name=id；缺少 autocomplete 属性时设为 off；
 * 对搜索、密码、URL 以及 id 含 Key/Model/Base/Proxy/Session 的字段关闭拼写检查。
 * @param {ParentNode} [root=document] 要处理的子树根节点。
 * @returns {void}
 */
export function prepareFields(root = document) {
  // 为缺少名称和自动填充设置的表单字段补充默认值。
  for (const field of root.querySelectorAll("input, select, textarea")) {
    if (!field.name && field.id) field.name = field.id;
    if (!field.hasAttribute("autocomplete")) field.setAttribute("autocomplete", "off");
    if (field.matches('input[type="search"], input[type="password"], input[type="url"], input[id*="Key"], input[id*="Model"], input[id*="Base"], input[id*="Proxy"], input[id*="Session"]')) {
      field.spellcheck = false;
    }
  }
}

/**
 * 将字符串中的 HTML 特殊字符转义为实体，供 innerHTML 模板拼接时防止注入。
 * 覆盖 & < > " ' 五个字符；普通 DOM 文本仍应优先使用 textContent。
 * @param {*} value 待转义的值（内部会 String() 转换）。
 * @returns {string} 转义后的安全 HTML 字符串。
 */
export function escapeHtml(value) {
  // 仅在需要拼接 HTML 时转义特殊字符，普通文本优先使用 textContent。
  return String(value).replace(/[&<>"']/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[char]));
}

/**
 * 用新选项列表更新 select，同时避免内容未变时重建 option（保留下拉框焦点/展开状态与 DOM 稳定性）。
 * 当 options 为空时，渲染一个值为空、文本为 fallbackLabel 的占位项并禁用 select。
 * @param {HTMLSelectElement} select 目标下拉框。
 * @param {{id: string, title: string}[]} options 选项数组，id 映射为 option.value，title 为显示文本。
 * @param {string} fallbackLabel 无选项时的占位文本。
 * @returns {void}
 */
export function selectOptions(select, options, fallbackLabel) {
  // 比较当前选项与新选项，内容一致时保留现有 DOM。
  const values = options.length ? options : [{ id: "", title: fallbackLabel }];
  // 使用 NUL 字符连接 value 与 text 作为签名，避免不同字段拼接产生歧义。
  const next = values.map((item) => item.id + item.title).join("\0");
  const current = [...select.options].map((item) => item.value + item.textContent).join("\0");
  if (current !== next) {
    // replaceChildren 一次性替换所有 option，减少多次 DOM 变更。
    select.replaceChildren(...values.map(({ id, title }) => new Option(title, id)));
  }
  // 没有真实选项时禁用下拉框，避免用户误操作占位项。
  select.disabled = !options.length;
}

/**
 * 格式化整数计数：有限数字使用 zh-CN 千分位格式，非有限值（null/undefined/NaN/Infinity）显示破折号占位。
 * @param {number} value 待格式化数值。
 * @returns {string} 本地化数字字符串或 "—"。
 */
export function count(value) {
  // 对非有限数值显示占位符。
  return Number.isFinite(value) ? value.toLocaleString("zh-CN") : "—";
}

/**
 * 将 0~1 的比例值格式化为保留两位小数的百分比字符串。
 * @param {number} value 比例（如 0.9234）。
 * @returns {string} 形如 "92.34%" 的字符串；非有限值返回“不可计算”。
 */
export function percent(value) {
  return Number.isFinite(value) ? `${(100 * value).toFixed(2)}%` : "不可计算";
}

// 北京时间格式化器：固定 Asia/Shanghai 时区与 24 小时制，避免受浏览器本地时区/时制影响。
const BEIJING_FORMATTER = new Intl.DateTimeFormat("zh-CN", {
  timeZone: "Asia/Shanghai",
  year: "numeric", month: "2-digit", day: "2-digit",
  hour: "2-digit", minute: "2-digit", second: "2-digit",
  hourCycle: "h23",
});
// 原始时间字符串 -> "YYYY-MM-DD HH:mm:ss" 的缓存，减少列表反复刷新时重复解析与格式化日期的开销。
const BEIJING_CACHE = new Map();

/**
 * 将时间值转换为北京时间 "YYYY-MM-DD HH:mm:ss" 字符串。
 * 结果按原始输入字符串缓存；无效时间返回空字符串；缓存达到 1000 条时整体清空以限制内存占用。
 * @param {string|number|Date|undefined|null} value 可被 Date 解析的时间值。
 * @returns {string} 格式化后的北京时间字符串；输入为空或非法日期时返回 ""。
 */
export function beijingTime(value) {
  // 缓存已格式化的时间，减少列表刷新时重复创建日期对象的开销。
  if (!value) return "";
  // 统一以字符串作为缓存键，Date 对象与数字也转为 String。
  const key = typeof value === "string" ? value : String(value);
  const cached = BEIJING_CACHE.get(key);
  if (cached !== undefined) return cached;
  const date = new Date(value);
  let output = "";
  if (!Number.isNaN(date.getTime())) {
    // formatToParts 提取各字段再拼接，确保输出固定为 "YYYY-MM-DD HH:mm:ss" 而非受区域设置影响的分隔符。
    const parts = BEIJING_FORMATTER.formatToParts(date);
    const part = (type) => parts.find((item) => item.type === type)?.value || "";
    output = `${part("year")}-${part("month")}-${part("day")} ${part("hour")}:${part("minute")}:${part("second")}`;
  }
  // 简单容量上限：超过 1000 条时清空缓存，避免长时间运行的页面无限积累历史时间字符串。
  if (BEIJING_CACHE.size >= 1000) BEIJING_CACHE.clear();
  // 限制缓存大小，避免长时间运行后持续积累时间字符串。
  BEIJING_CACHE.set(key, output);
  return output;
}

/**
 * 将日志行首的 ISO 时间转换为北京时间，行中其余文本原样保留。
 * 匹配格式：以 "YYYY-MM-DDTHH:MM:SS..." 形式的时间开头，后跟空白与正文。
 * @param {string} line 原始日志行。
 * @returns {string} 时间已本地化（北京时间）的日志行；不符合格式时原样返回。
 */
export function beijingLog(line) {
  // 仅转换行首符合时间格式的日志，其他文本保持原样。
  const match = String(line).match(/^(\d{4}-\d{2}-\d{2}T[^\s]+)\s+(.*)$/);
  return match ? `${beijingTime(match[1])} ${match[2]}` : String(line);
}

/**
 * 构造统计瓦片 DOM：包含指标名（.k）、数值（.v）与补充说明（.s）三行。
 * @param {string} label 指标名称。
 * @param {string|number} value 指标主数值。
 * @param {string|number} detail 补充说明/副文本。
 * @returns {HTMLDivElement} 带 class="stat" 的瓦片元素。
 */
export function metricTile(label, value, detail) {
  // 构造由标题、数值和说明组成的统计块。
  const tile = el("div", null, "stat");
  tile.append(el("div", label, "k"), el("div", value, "v"), el("div", detail, "s"));
  return tile;
}
