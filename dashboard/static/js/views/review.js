/**
 * 文件：dashboard/static/js/views/review.js
 * 职责：嵌入总览页的请求复核面板核心实现（支持实时轮询与归档视图）。
 *
 * 页面负责：
 *  1. 按轮次（campaign）读取请求列表（运行中读取网关实时记录，结束后读取归档投影），
 *     支持分类筛选、关键字搜索、路由/状态码过滤、仅看含 Payload 的请求、分页，
 *     以及归档生成后按当前筛选条件导出 JSONL 样本；
 *  2. 展示单条请求的检测链路（检测判定 → 网关动作 → 服务端结果）、请求元信息、
 *     Payload 原文与解码后内容、历史证据与服务端真值 SQL；
 *  3. 通过 /api/campaigns/{id}/samples/{request_id} 异步加载并展示请求/响应报文、
 *     响应耗时与长度、数据库实际执行前后的 SQL 对比（实时阶段回退到网关原始录制）；
 *  4. 实验运行中每约 2 秒静默轮询 /live-review，仅在有变化时重绘列表；归档后启用
 *     人工标注编辑器，把标签/复核人/依据编号追加提交到后端标注历史，并用 revision 做乐观并发控制。
 *
 * DOM 约定：面板骨架来自 index.html 中的 #traceArchive 容器，首次挂载时克隆
 * <template id="archiveTemplate"> 的内部结构；所有节点通过 core/dom.js 的 $() 按 id 获取。
 */
import { api } from "../core/api.js";
import { $, badge, buttonBusy, count, el, escapeHtml, prepareFields, selectOptions, text } from "../core/dom.js";
import { archiveChoice, chooseArchive, findCampaign } from "../core/campaigns.js";
import { getState } from "../core/store.js";
import { toast } from "../core/toast.js";

/**
 * 顶部筛选分类按钮的键与显示名映射。
 * 键会作为 category 查询参数发给后端，同时也参与导出文件名拼接。
 */
const categories = {
  all: "全部",
  undetected: "未检出",
  success: "成功注入",
  detected: "已检出",
};
/**
 * 网关动作（gateway_action）枚举值到中文标签的映射。
 * 未知值由模板中的兜底显示处理。
 */
const actions = { blocked: "已阻断", forwarded: "已放行", forward_error: "转发失败", unknown: "待核验" };
/**
 * 服务端成功证据键（success_evidence / evidence 数组元素）到中文名称的映射。
 * 遇到未知证据键时显示原始键名。
 */
const evidenceNames = {
  query_struct_diff: "结构变化", time_based: "耗时异常", error_based: "错误信号",
  canary_exfil: "测试标记", side_effect: "写入迹象",
};
/**
 * 各类服务端证据键对应的详细说明文案，用于真值说明区域拼接待解释的判定依据。
 */
const evidenceNotes = {
  query_struct_diff: "数据库日志中实际执行的 SQL 与正常基线请求不同，攻击者输入进入了 SQL 结构。",
  time_based: "响应耗时明显高于基线，时间盲注生效。",
  error_based: "响应包含数据库错误特征（MySQL/MariaDB、PostgreSQL、SQLite 等）。",
  canary_exfil: "响应或数据库日志中出现了预设的测试标记（可选功能，当前实验未启用）。",
  side_effect: "数据库执行了基线之外的写操作。",
};
/**
 * 独立标签来源（label_source）到中文说明的映射；缺失时界面提示“未提供有效来源与版本”。
 */
const sources = { human_review: "人工复核", curated_case: "预标注用例" };
/**
 * 服务端结果（server_outcome / truth_success 汇总后）到中文说明的映射，用于详情链路“服务端”一栏。
 */
const outcomes = { success: "有证据确认成功", failure: "有证据确认未成功", unknown: "待核验", not_observed: "未观测" };
/**
 * 服务端结果在列表表格单元中使用的短标签映射；未命中时回退为“待核验”。
 */
const resultLabels = { success: "成功", failure: "未成功", unknown: "待核验", not_observed: "未观测" };

/** 当前选中的实验轮次 ID（campaign_id）；为空表示尚无归档可读。 */
let campaignId = "";
/**
 * 当前页面数据的缓存签名（JSON.stringify([campaignId, review_revision])）。
 * 只要轮次或复核版本号变化就重新请求，避免重复加载同一版本数据。
 */
let revision = "";
/** 当前分类筛选键（categories 的键之一）。 */
let category = "all";
/** 关键字搜索词（已去除首尾空白），随请求以参数 q 发送。 */
let query = "";
/** 路由筛选值；空字符串表示“全部路由”。 */
let route = "";
/** HTTP 状态码筛选值；空字符串表示“全部状态码”。 */
let status = "";
/** 当前分页起始偏移量（从 0 开始）。 */
let offset = 0;
/** 每页条数（分页大小），与 #samplePageSize 下拉框同步。 */
let limit = 10;
/** 是否仅展示包含有效 Payload 的请求，默认开启。 */
let payloadOnly = true;
/** 当前在详情区选中的 request_id；切换分页或筛选时会被清空。 */
let selection = "";
/** 最近一次 /review 接口返回的完整结果对象；为 null 表示尚未加载或加载失败。 */
let result = null;
/** 搜索输入防抖定时器句柄，用于 250ms 内合并多次按键。 */
let timer;
/** 当前列表请求的 AbortController，用于在新请求发起或输入变化时取消旧请求。 */
let controller;
/** 当前报文明细请求（loadTraffic）的 AbortController。 */
let detailController;
/** 当前正在加载/展示的明细缓存键（campaignId + "/" + request_id），用于丢弃过期响应。 */
let detailKey = "";
/** 模板与事件是否已初始化，防止重复克隆模板和重复绑定事件监听器。 */
let initialized = false;
/** 当前响应报文的展示方式："raw" 显示原始 HTTP 报文，"rendered" 用沙箱 iframe 预览 HTML。 */
let responseMode = "raw";
/** 当前正在展示的响应对象；用于在 Raw/渲染 之间切换时重建预览，切换请求时清空。 */
let currentResponse = null;
/** 当前请求的 URL；构造 HTML 预览的 <base> 时让相对资源按原请求地址解析。 */
let currentRequestUrl = "";
/** 当前样本所属靶场；本地靶场预览资源改由控制台静态路由提供，避免经网关访问已关闭的靶场。 */
let currentLabId = "";
/** 当前样本的 Payload 信息（raw/decoded/param/location/family），用于全屏预览顶部展示。 */
let currentPayload = null;
/** 控制台可代理本地静态资源的靶场 ID 集合。 */
const LOCAL_LAB_IDS = new Set(["sqli-labs", "dvna", "dvwa", "juice-shop", "bwapp", "vulnado"]);
/** 最近一次成功渲染的响应 JSON 签名；后台轮询结果未变化时跳过整页 DOM 重建。 */
let resultSignature = "";
/** 当前详情区已渲染的行签名；轮询刷新列表但选中行内容未变时不重复加载报文。 */
let detailSignature = "";
/** 实时轮询定时器句柄及其绑定的 campaign_id。 */
let pollTimer = null;
let pollCampaign = "";
/** 实验处于这些阶段时每 2 秒静默轮询一次接口；进入结束/失败阶段后停止轮询。 */
const LIVE_STAGES = new Set(["created", "baseline", "running", "collecting", "evaluating"]);
/** 实时轮询间隔（毫秒）。 */
const LIVE_POLL_MS = 2000;

/**
 * 计算请求行在界面上展示的“可评分状态”文案。
 * @param {object} row 归档请求行，来自 /review 接口 items。
 * @returns {string} 标识异常 / 待标注 / 可评分 / 判定缺失 四者之一：
 *   identifiable 为假表示缺少有效请求 ID 或 ID 重复；request_label 为 unknown 表示尚无独立标签；
 *   否则依据 eligible 字段区分是否满足评分条件。
 */
function eligibleText(row) {
  if (!row.identifiable) return "标识异常";
  if (row.request_label === "unknown") return "待标注";
  return row.eligible ? "可评分" : "判定缺失";
}

/**
 * 将独立标签（request_label）转为展示文案。
 * @param {object} row 含 request_label 字段的对象（也用于标注历史事件）。
 * @returns {string} SQLi / 正常 / 待标注。
 */
function labelOf(row) {
  return { sqli: "SQLi", benign: "正常" }[row.request_label] || "待标注";
}

/**
 * 将模型检测结果（prediction.label）转为展示文案。
 * @param {object} row 归档请求行，需包含 prediction 对象。
 * @returns {string} 检出 / 未检出 / 缺失。
 */
function verdict(row) {
  return { sqli: "检出", benign: "未检出" }[row.prediction.label] || "缺失";
}

// 实时轮次会把服务端真值（truth_success）与人工复核的 server_outcome 分开记录：
// 当 truth_success 为真时，应直接展示为“成功”，而不是沿用默认的“待核验”。
function serverOutcome(row) {
  if (row.truth_success) return "success";
  return row.server_outcome;
}

/**
 * 构造一对 <dt>标签</dt><dd>值</dd> 节点，供各详情区域通过 replaceChildren/spread 使用。
 * @param {string} label 字段名称。
 * @param {*} value 字段显示值（字符串或 DOM 节点）。
 * @returns {Array<HTMLElement>} 长度固定为 2 的节点数组。
 */
function pair(label, value) {
  return [el("dt", label), el("dd", value)];
}

/**
 * 将视图重置为“加载中 / 空 / 错误”占位状态，并清理上一次的详情与报文明细 DOM。
 * @param {string} message 提示文案，写入 #sampleHint。
 * @param {boolean} [error=false] 是否为错误状态（显示重试按钮、标记标签为失败样式）。
 * @param {boolean} [noArchive=false] 是否表示当前轮次尚无归档（标签显示“暂无记录”）。
 * @returns {void}
 * 副作用：中止未完成的报文明细请求、清空多处列表节点、切换 #archiveContent 与
 * #traceTraffic 的隐藏状态，并在文案以“正在”开头且非错误时添加 loading-message 类。
 */
function showMessage(message, error = false, noArchive = false) {
  detailController?.abort();
  detailKey = "";
  // 占位状态清空后，下次加载必须重新渲染而不是被签名缓存跳过。
  resultSignature = "";
  detailSignature = "";
  $("traceTraffic").hidden = true;
  $("archiveContent").hidden = true;
  $("sampleBody").replaceChildren();
  $("traceDetails").replaceChildren();
  $("reviewFlow").replaceChildren();
  text("traceRequest", "");
  text("traceEvidence", "");
  $("archiveStatus").hidden = false;
  $("archiveRetry").hidden = !error;
  text("sampleHint", message);
  $("sampleHint").classList.toggle("loading-message", !error && message.startsWith("正在"));
  badge("sampleTag", error ? "读取失败" : noArchive ? "暂无记录" : "加载中", error ? "bad" : "");
}

/**
 * 把请求/响应头对象序列化为 HTTP 报文风格的文本。
 * @param {Object<string, string|string[]>|null|undefined} headers 头部键值对象；数组值以逗号连接。
 * @returns {string} 每行一条 "Key: Value"，非对象输入返回空字符串。
 */
function headersText(headers) {
  if (!headers || typeof headers !== "object") return "";
  return Object.entries(headers).map(([key, value]) =>
    key + ": " + (Array.isArray(value) ? value.join(", ") : value)).join("\n");
}

/**
 * 将后端返回的请求对象格式化为近似原始 HTTP 请求报文的文本。
 * @param {object} request 请求对象，可含 method、url/path、headers、body_text。
 * @returns {string} 请求行 + 头部 + 空行 + 请求体（缺省显示占位中文说明）。
 */
function requestMessageText(request) {
  const requestLine = [request?.method || "", request?.url || request?.path || ""].filter(Boolean).join(" ");
  const head = [requestLine, headersText(request?.headers)].filter(Boolean).join("\n");
  return head + "\n\n" + (request?.body_text || "（无请求体）");
}

/**
 * 将后端返回的响应对象格式化为近似原始 HTTP 响应报文的文本。
 * @param {object|null} response 响应对象；为 null 表示请求被阻断或未到达服务端。
 * @returns {string} 状态行 + 头部 + 空行 + 响应体；无响应时返回固定说明文本。
 */
function responseMessageText(response) {
  if (!response) return "（无响应报文：请求被网关阻断或未到达服务端）";
  const head = ["HTTP " + (response.status ?? "—"), headersText(response.headers)].filter(Boolean).join("\n");
  return head + "\n\n" + (response.body_text || "（无响应体）");
}

/**
 * 按名称不区分大小写地读取响应头值。
 * @param {Object<string, string|string[]>|null|undefined} headers 头部键值对象。
 * @param {string} name 小写头名称，例如 "content-type"。
 * @returns {string} 头部值（数组以逗号连接）；不存在时返回空字符串。
 */
function headerValue(headers, name) {
  if (!headers || typeof headers !== "object") return "";
  const key = Object.keys(headers).find(item => item.toLowerCase() === name);
  if (!key) return "";
  const value = headers[key];
  return Array.isArray(value) ? value.join(", ") : String(value ?? "");
}

/**
 * 判断响应是否是可用于页面渲染的 HTML/XHTML。
 * 优先看 Content-Type；缺失或不可靠时再嗅探正文开头是否为 HTML 文档。
 * @param {object|null} response 响应对象（需含 headers 与 body_text）。
 * @returns {boolean} 是 HTML 响应返回 true。
 */
function isHtmlResponse(response) {
  if (!response) return false;
  const contentType = headerValue(response.headers, "content-type").toLowerCase();
  if (contentType.includes("text/html") || contentType.includes("application/xhtml+xml")) return true;
  // 明确声明为 JSON/纯文本等其他类型时不把正文当页面渲染。
  if (contentType) return false;
  const body = String(response.body_text || "").trimStart().toLowerCase();
  return body.startsWith("<!doctype html") || body.startsWith("<html") || body.startsWith("<body");
}

/**
 * 构造用于 iframe.srcdoc 的 HTML 预览文档。
 * 本地靶场的相对路径与根路径资源改写到控制台的 /api/lab-assets/<lab>/ 路由，
 * 避免每次渲染都经网关请求已关闭的靶场而长时间等待；其他靶场仍以原请求地址为 <base>。
 * 同时禁止发送 Referer，脚本执行由 iframe 的 sandbox="" 阻断。
 * @param {object} response 响应对象。
 * @param {string} requestUrl 原始请求 URL（可能为相对路径或空）。
 * @param {string} [labId=""] 样本所属靶场 ID。
 * @returns {string} 可赋给 iframe.srcdoc 的 HTML 文本。
 */
function responsePreviewDocument(response, requestUrl, labId = "") {
  let html = String(response?.body_text || "");
  let baseHref = "";
  const local = LOCAL_LAB_IDS.has(labId);
  let assetBase = "";
  try {
    if (local) {
      // srcdoc iframe 的文档地址是 about:srcdoc，相对 base 无法解析，必须拼上控制台源站。
      assetBase = window.location.origin + "/api/lab-assets/" + encodeURIComponent(labId) + "/";
      const url = new URL(requestUrl || "/", window.location.href);
      const dir = url.pathname.slice(0, url.pathname.lastIndexOf("/") + 1) || "/";
      baseHref = assetBase + dir.replace(/^\//, "");
      // 根路径引用（如 DVWA 的 /dvwa/css/main.css）不受 <base> 影响，改写到同一静态路由。
      html = html.replace(/(\s(?:href|src)\s*=\s*)(["'])\/(?!\/)/gi, (match, attr, quote) => attr + quote + assetBase);
    } else if (requestUrl) {
      const url = new URL(requestUrl, window.location.href);
      if (url.protocol === "http:" || url.protocol === "https:") baseHref = url.href;
    }
  } catch {
    // 非法 URL 时放弃 <base>，直接按相对路径渲染，不影响正文展示。
  }
  const inject = (baseHref ? '<base href="' + escapeHtml(baseHref) + '">' : "") +
    '<meta name="referrer" content="no-referrer">';
  if (/<head[^>]*>/i.test(html)) return html.replace(/<head[^>]*>/i, match => match + inject);
  if (/<html[^>]*>/i.test(html)) return html.replace(/<html[^>]*>/i, match => match + inject);
  return inject + html;
}

/**
 * 在全屏预览顶部展示当前样本的注入 Payload 与参数/位置/家族信息；无 Payload 时隐藏该栏。
 * @returns {void}
 */
function renderLightboxPayload() {
  const box = $("responseLightboxPayload");
  if (!box) return;
  const payload = currentPayload && typeof currentPayload === "object" ? currentPayload : {};
  const raw = payload.raw || payload.decoded || "";
  if (!raw) {
    box.hidden = true;
    return;
  }
  box.hidden = false;
  const meta = [
    payload.param ? "参数 " + payload.param : "",
    payload.location || "",
    payload.family ? "家族 " + payload.family : "",
  ].filter(Boolean);
  text("responseLightboxPayloadMeta", meta.join(" · "));
  text("responseLightboxPayloadRaw", raw);
  const decoded = payload.decoded && payload.decoded !== payload.raw ? payload.decoded : "";
  $("responseLightboxPayloadDecodedRow").hidden = !decoded;
  text("responseLightboxPayloadDecoded", decoded);
}

/**
 * 打开响应页面全屏预览层：把当前 HTML 预览文档复制到占满视口的 iframe 中显示。
 * @returns {void}
 */
function openResponseLightbox() {
  if (!isHtmlResponse(currentResponse)) return;
  const overlay = $("responseLightbox");
  const frame = $("responseLightboxFrame");
  if (!overlay || !frame) return;
  renderLightboxPayload();
  frame.srcdoc = responsePreviewDocument(currentResponse, currentRequestUrl, currentLabId);
  overlay.hidden = false;
  document.body.classList.add("lightbox-open");
  $("responseLightboxClose").focus();
}

/**
 * 关闭响应页面全屏预览层，并清空全屏 iframe 的 srcdoc、恢复页面滚动。
 * @returns {void}
 */
function closeResponseLightbox() {
  const overlay = $("responseLightbox");
  if (!overlay || overlay.hidden) return;
  const frame = $("responseLightboxFrame");
  if (frame) frame.removeAttribute("srcdoc");
  overlay.hidden = true;
  document.body.classList.remove("lightbox-open");
  const trigger = $("traceResponseExpand");
  if (trigger && !trigger.hidden) trigger.focus();
}

/**
 * 根据当前 responseMode 刷新响应报文区域：Raw 显示 pre 原始报文，渲染显示沙箱 iframe。
 * 非 HTML 响应隐藏切换条，只保留 Raw 文本；渲染模式下才按需写入 srcdoc，切回 Raw 时清空预览。
 * @returns {void}
 */
function renderResponseView() {
  const response = currentResponse;
  const html = isHtmlResponse(response);
  const rendered = html && responseMode === "rendered";
  $("traceResponseView").hidden = !html;
  $("traceResponseRaw").setAttribute("aria-pressed", String(responseMode === "raw"));
  $("traceResponseRendered").setAttribute("aria-pressed", String(rendered));
  $("traceResponseExpand").hidden = !rendered;
  if (!rendered) closeResponseLightbox();
  text("traceResponseText", responseMessageText(response));
  $("traceResponseText").hidden = rendered;
  const frame = $("traceResponseFrame");
  frame.hidden = !rendered;
  if (rendered) {
    if (!frame.getAttribute("srcdoc")) {
      frame.srcdoc = responsePreviewDocument(response, currentRequestUrl, currentLabId);
      // 详情栏独立滚动时，切换渲染视图后把预览滚入可视区域，避免看起来像空白。
      requestAnimationFrame(() => frame.scrollIntoView({ block: "nearest" }));
    }
  } else {
    // 切回 Raw 或新请求加载中时清空 srcdoc，避免隐藏的 iframe 继续加载外部资源。
    frame.removeAttribute("srcdoc");
  }
}

/**
 * 重置响应视图状态（切换请求或加载中时调用），并清理预览 iframe。
 * @returns {void}
 */
function resetResponseView() {
  responseMode = "raw";
  currentResponse = null;
  currentRequestUrl = "";
  currentLabId = "";
  currentPayload = null;
  closeResponseLightbox();
  $("traceResponseView").hidden = true;
  $("traceResponseExpand").hidden = true;
  $("traceResponseText").hidden = false;
  $("traceResponseFrame").hidden = true;
  $("traceResponseFrame").removeAttribute("srcdoc");
}

/**
 * 在目标容器中展示 SQL 文本，并把高亮片段（通常是攻击者注入的原始 Payload）包进 <mark>。
 * @param {HTMLElement} target 目标容器，例如 #traceSqlBefore 或 #traceSqlAfter。
 * @param {string} sql 要展示的完整 SQL 文本。
 * @param {string} [highlight] 需要高亮的子串；未提供或未命中时整段作为纯文本展示。
 * @returns {void}
 * 使用纯文本节点 + slice 拼接而非 innerHTML，避免 SQL 内容触发 XSS。
 */
function appendSql(target, sql, highlight) {
  target.replaceChildren();
  const needle = highlight || "";
  const index = needle && sql ? sql.indexOf(needle) : -1;
  if (index < 0) {
    target.textContent = sql || "";
    return;
  }
  const mark = el("mark", needle);
  target.append(sql.slice(0, index), mark, sql.slice(index + needle.length));
}

/**
 * 渲染“服务端真值 / SQL 对比”区域（#traceTruth）。
 * @param {object} detail 样本明细对象（来自 GET /api/campaigns/{id}/samples/{request_id}），
 *   关注字段：ground_truth{query_before, query_after, queries}、success_evidence、
 *   attack_success、payload.raw。
 * @returns {void}
 * 边界条件：无 ground_truth 对象或其中没有可展示 SQL 时隐藏整个区域；queries 只有 0/1 条时
 * 隐藏多语句列表；若查不到对应证据键的说明文案则只展示已命中的 notes。
 * 副作用：通过 appendSql 将攻击者 payload 在 query_after 中高亮标出。
 */
function renderTruth(detail) {
  const truth = detail.ground_truth && typeof detail.ground_truth === "object" ? detail.ground_truth : null;
  const before = truth?.query_before || "";
  const after = truth?.query_after || "";
  const queries = Array.isArray(truth?.queries) ? truth.queries : [];
  const evidence = (detail.success_evidence || []).map(key => evidenceNames[key] || key);
  // 没有任何真值 SQL 可展示时隐藏整个真值块，避免出现空白占位区域。
  if (!truth || (!before && !after && !queries.length)) {
    $("traceTruth").hidden = true;
    return;
  }
  $("traceTruth").hidden = false;
  // 将服务端证据键转换为解释文案；未知键在 notes 中被过滤掉，但 evidence 仍保留原键名供展示。
  const notes = (detail.success_evidence || []).map(key => evidenceNotes[key]).filter(Boolean);
  text("traceTruthNote", detail.attack_success
    ? "服务端真值确认：数据库实际执行了被攻击者改写后的 SQL。" + (notes.join(" "))
    : notes.join(" ") || "未记录可核验的数据库证据。");
  appendSql($("traceSqlBefore"), before || "（未记录基线）");
  appendSql($("traceSqlAfter"), after || "（未记录执行语句）", detail.payload?.raw || "");
  $("traceQueriesBlock").hidden = queries.length <= 1;
  text("traceQueriesText", queries.join("\n"));
}

/**
 * 渲染单个样本的“流量详情”区域（#traceTraffic）：成功标志、证据、置信度、请求/响应元信息、
 * 完整请求/响应报文，并调用 renderTruth 渲染数据库真值对比。
 * @param {object} detail GET /api/campaigns/{id}/samples/{request_id} 的返回对象。
 * @returns {void}
 * 副作用：取消 #traceTrafficStatus 的加载状态（隐藏并清空文本），重建 #traceTrafficMeta 的
 * <dt>/<dd> 列表，以及填充 #traceRequestText / #traceResponseText。
 */
function renderTraffic(detail) {
  $("traceTraffic").hidden = false;
  const success = detail.attack_success === true;
  badge("traceSuccessTag", success ? "攻击成功" : "未确认成功", success ? "ok" : "");
  $("traceTrafficStatus").hidden = true;
  text("traceTrafficStatus", "");
  const evidence = (detail.success_evidence || []).map(key => evidenceNames[key] || key);
  const response = detail.response;
  // 基础元信息始终展示；耗时与响应体长度只有响应存在且为有限数字时才追加。
  const meta = [
    ...pair("成功标志", success ? "攻击成功（服务端真值确认）" : "未确认成功"),
    ...pair("成功依据", evidence.length ? evidence.join("、") : "—"),
    ...pair("置信度", detail.success_confidence || "—"),
    ...pair("请求", [detail.request?.method, detail.request?.url || detail.request?.path].filter(Boolean).join(" ") || "—"),
    ...pair("响应状态", response ? "HTTP " + response.status : "无响应"),
  ];
  if (response) {
    if (Number.isFinite(response.duration_ms)) meta.push(...pair("响应耗时", response.duration_ms + " ms"));
    if (Number.isFinite(response.body_len)) meta.push(...pair("响应体长度", response.body_len + " 字节"));
  }
  $("traceTrafficMeta").replaceChildren(...meta);
  renderTruth(detail);
  text("traceRequestText", requestMessageText(detail.request));
  // 每次加载新样本都回到 Raw 视图；仅当响应为 HTML 时才显示 Raw/渲染页面切换条。
  currentResponse = response;
  currentRequestUrl = detail.request?.url || detail.request?.path || "";
  currentLabId = detail.lab_id || "";
  currentPayload = detail.payload && typeof detail.payload === "object" ? detail.payload : null;
  responseMode = "raw";
  renderResponseView();
}

/**
 * 异步加载并渲染选中请求的报文明细。
 * @param {object} row 列表中的归档请求行，使用其中 campaignId 与 request_id。
 * @returns {Promise<void>} 不抛出异常；错误只在 UI 上提示。
 * 缓存/并发控制：先中止上一个 detailController，再以 campaignId + "/" + request_id 作为
 * detailKey；请求返回或失败时若 detailKey 已变化（用户已点了其他行）则丢弃结果。
 * 超时：与调用方 AbortSignal 组合 15 秒超时。
 */
async function loadTraffic(row) {
  // 同一时刻只保留一个明细请求：取消旧请求并立即更新 detailKey，旧请求返回后会因键不匹配被丢弃。
  detailController?.abort();
  const active = new AbortController();
  detailController = active;
  const key = campaignId + "/" + row.request_id;
  detailKey = key;
  // 先切换到“读取中”状态并清空上一次的元信息、真值 SQL、请求/响应文本，避免短暂显示旧数据。
  $("traceTraffic").hidden = false;
  badge("traceSuccessTag", "读取中", "");
  $("traceTrafficStatus").hidden = false;
  text("traceTrafficStatus", "正在读取请求/响应报文…");
  $("traceTrafficMeta").replaceChildren();
  $("traceTruth").hidden = true;
  $("traceSqlBefore").textContent = "";
  $("traceSqlAfter").textContent = "";
  text("traceRequestText", "");
  text("traceResponseText", "");
  resetResponseView();
  try {
    const detail = await api("/api/campaigns/" + encodeURIComponent(campaignId) +
      "/samples/" + encodeURIComponent(row.request_id),
      { signal: AbortSignal.any([active.signal, AbortSignal.timeout(15000)]) });
    // 键已变化说明用户又点了别的行，丢弃本次结果。
    if (detailKey !== key) return;
    renderTraffic(detail);
  } catch (error) {
    // 主动取消（AbortError）或已过期请求不展示错误，避免误导用户。
    if (detailKey !== key || error.name === "AbortError") return;
    $("traceTrafficStatus").hidden = false;
    text("traceTrafficStatus", "读取报文明细失败 · " + error.message);
    badge("traceSuccessTag", "读取失败", "bad");
  }
}

/**
 * 渲染右侧/底部详情面板（#reviewDetail）：请求标题、检测链路三步流程、元信息键值列表、
 * Payload 原文与解码后内容、证据说明、标注编辑器与标注历史，并触发报文明细加载。
 * @param {object} row 选中的归档请求行。
 * @returns {void}
 * 副作用：修改 #annotationLabel 的当前值、重建 #annotationHistory、调用 loadTraffic。
 */
function renderDetail(row) {
  const panel = $("reviewDetail");
  panel.hidden = false;
  // 标题优先展示请求 ID；缺少 ID 时给出明确提示，而不是显示 "undefined"。
  text("traceRequest", row.request_id || "缺少有效请求 ID");
  // traceMode 标签显示该行是否可评分；eligible 为真时用 ok 绿色样式，否则用 warn 警告样式。
  badge("traceMode", eligibleText(row), row.eligible ? "ok" : "warn");
  const source = sources[row.label_source];
  // 仅当检测判定存在且分数为有限数字时才格式化为两位小数，否则显示破折号。
  const score = row.prediction.label && Number.isFinite(row.prediction.score) ? row.prediction.score.toFixed(2) : "—";
  // 检测链路三步：模型判定 → 网关动作 → 服务端结果；服务端结果通过 serverOutcome 合并真值。
  const stages = [
    ["检测判定", verdict(row)],
    ["网关动作", actions[row.gateway_action]],
    ["服务端", outcomes[serverOutcome(row)]],
  ];
  $("reviewFlow").replaceChildren(...stages.map(([name, value]) => {
    const step = el("li");
    step.append(el("span", name), el("strong", value));
    return step;
  }));
  // 详情元信息列表：按相同顺序生成 <dt>/<dd> 对。
  const detailRows = [
    ...pair("所属轮次", campaignId),
    ...pair("请求路由", [row.method, row.route || "未记录"].filter(Boolean).join(" ")),
    ...pair("独立标签", labelOf(row)),
    ...pair("标注来源", source ? [source, row.label_version].filter(Boolean).join(" · ") : "未提供有效来源与版本"),
    ...pair("检测分数", score),
    ...pair("上游状态", row.status ? "HTTP " + row.status : row.gateway_action === "blocked" ? "未到达" : "未记录"),
  ];
  // Payload 优先取原始值，原始值缺失时退回解码后的值。
  const rawPayload = row.payload?.raw || row.payload?.decoded || "";
  if (rawPayload) {
    const payloadValue = el("dd");
    payloadValue.append(el("code", rawPayload, "payload-value"));
    detailRows.push(el("dt", "实际 Payload"), payloadValue);
    // 位置/参数名/攻击家族任一存在时追加“Payload 位置”一行，缺失的片段自动过滤。
    if (row.payload?.parameter || row.payload?.family || row.payload?.location) {
      detailRows.push(...pair("Payload 位置", [
        row.payload.location,
        row.payload.parameter ? "参数 " + row.payload.parameter : "",
        row.payload.family ? "家族 " + row.payload.family : "",
      ].filter(Boolean).join(" · ")));
    }
    // 仅当存在解码结果且与原文不同时才额外展示“解码后 Payload”，避免重复。
    if (row.payload.decoded && row.payload.decoded !== row.payload.raw) {
      const decodedValue = el("dd");
      decodedValue.append(el("code", row.payload.decoded, "payload-value"));
      detailRows.push(el("dt", "解码后 Payload"), decodedValue);
    }
  } else {
    detailRows.push(...pair("实际 Payload", "归档未记录（旧数据或正常流量）"));
  }
  $("traceDetails").replaceChildren(...detailRows);
  // 证据说明带优先级：网关阻断 > 真值成功 > 历史证据列表 > 仅证据引用 > 无证据。
  const evidence = row.evidence.map(key => evidenceNames[key]).filter(Boolean);
  text("traceEvidence", row.gateway_action === "blocked" ? "网关已阻断，服务端未观测。"
    : row.truth_success ? "真值确认注入生效" + (evidence.length ? " · " + evidence.join("、") : "") + "。"
    : evidence.length ? "历史证据 · " + evidence.join("、") + "。线索不替代独立标签。"
    : row.has_evidence ? "归档附有证据引用。" : "未记录可核验的服务端证据。");
  // 标识异常的行无法唯一对应后端请求，或实时阶段尚未生成归档（无 revision 可做并发校验）时隐藏标注编辑器。
  const canAnnotate = Boolean(row.identifiable) && result?.source !== "live" && Boolean(result?.revision);
  $("annotationEditor").hidden = !canAnnotate;
  $("annotationLabel").value = row.request_label === "unknown" ? "" : row.request_label;
  // 重建标注历史列表：每条记录展示标签、复核人、依据编号与记录时间。
  const history = $("annotationHistory");
  history.replaceChildren(...(row.decisions || []).map(event => {
    const item = el("li");
    item.append(el("strong", labelOf({ request_label: event.label })),
      el("span", [event.reviewer, event.reference, event.recorded_at].join(" · ")));
    return item;
  }));
  text("annotationStatus", result?.source === "live"
    ? "实验结束后生成归档，即可进行人工标注。"
    : row.decisions?.length
      ? "最近一次标注为 " + labelOf(row) + "，再次保存会追加新版本。"
      : "此请求尚无人工标注记录。");
  // 详情渲染完毕后再异步加载报文明细，避免阻塞列表与详情的基础信息显示。
  loadTraffic(row);
}

/**
 * 根据最近一次接口结果 result 渲染整个归档页面：筛选下拉框、分类按钮与计数、列表表格、
 * 选中行详情、分页信息和每页条数选择器。
 * @returns {void}
 * 边界条件：
 *  - result 为空（尚未加载）时直接返回；
 *  - summary.present 为假表示该轮没有归档文件，展示“暂无归档”；
 *  - 筛选后 items 为空时只更新空态提示并隐藏归档内容；
 *  - 若 selection 指向的请求不在当前结果中，转入错误占位状态；
 *  - 当没有任何 identifiable 的行可选时，显示标识异常提示，不加载详情。
 * 副作用：会调用 renderDetail -> loadTraffic，从而发起报文明细请求。
 */
function renderPage() {
  if (!result) return;
  const { summary, matched, items, routes, statuses = [], counts } = result;
  if (!summary.present) {
    showMessage("本轮尚无归档文件。", false, true);
    return;
  }
  // 实时轮次显示“实时更新中”；归档轮次启用导出按钮，实时阶段先禁用导出。
  const liveSource = result.source === "live" && result.available !== false;
  const exportButton = $("exportSamples");
  exportButton.disabled = result.source === "live";
  exportButton.title = result.source === "live"
    ? "实验结束后生成归档，届时可导出当前筛选样本"
    : "导出当前筛选结果的样本（JSONL：请求报文、响应报文、攻击成功标志等）";
  text("sampleLiveStatus", liveSource ? "实时更新中 · 约 2 秒刷新"
    : result.source === "archive" ? "已读取本轮归档" : "等待网关记录…");
  $("sampleLiveStatus").classList.toggle("is-live", liveSource);
  selectOptions($("traceRoute"), [{ id: "", title: "全部路由" },
    ...routes.map(id => ({ id, title: id === "unavailable" ? "路由未记录" : id }))]);
  $("traceRoute").value = route;
  // 只有存在多条路由（或当前已选中某一项）时才允许切换下拉框，避免无意义操作。
  $("traceRoute").disabled = !route && routes.length < 2;
  selectOptions($("traceStatus"), [{ id: "", title: "全部状态码" },
    ...statuses.map(value => ({ id: value, title: value === "none" ? "无响应（阻断/未到达）" : "HTTP " + value }))]);
  $("traceStatus").value = status;
  $("traceStatus").disabled = !status && statuses.length < 2;
  // 每次渲染都重建分类按钮，以便同步最新的各分类计数并更新 aria-pressed 选中态。
  $("sampleFilters").replaceChildren(...Object.entries(categories).map(([key, name]) => {
    const button = el("button", name, "sample-filter");
    button.type = "button";
    button.dataset.filter = key;
    button.setAttribute("aria-pressed", String(category === key));
    button.append(el("span", count(counts[key] ?? 0), "n"));
    return button;
  }));
  // 标签显示“当前筛选命中数 / 轮次总样本数”，并标注当前是否仅统计含 Payload 的请求。
  badge("sampleTag", count(matched) + " / " + count(result.scope_total ?? summary.total) +
    (payloadOnly ? " 条，含 Payload" : " 条"));
  $("archiveStatus").hidden = items.length > 0;
  $("sampleHint").classList.remove("loading-message");
  $("archiveRetry").hidden = true;
  $("archiveContent").hidden = !items.length;
  if (!items.length) {
    // 区分“筛选无结果”“轮次内本就没有含 Payload 请求”“轮次归档为空”三种空态文案。
    text("sampleHint", (result.scope_total ?? 0) ? "当前筛选没有匹配请求。"
      : payloadOnly ? "该轮没有带有效 Payload 的请求。" : "该轮没有归档请求。");
    return;
  }
  // 优先保持用户当前选中的请求；未选中时默认选第一条可唯一标识的行。
  const chosen = selection ? items.find(r => r.identifiable && r.request_id === selection) : items.find(r => r.identifiable);
  if (selection && !chosen) {
    // 传入的 selection 不在当前页/筛选结果中，说明归档可能已被更新，提示重新读取。
    showMessage("当前归档找不到所选请求，请重新读取。", true);
    return;
  }
  // 列表渲染完成后给面板加上 detailed 类，用于布局上展开右侧详情区域。
  $("archivePanel").classList.add("detailed");
  $("sampleBody").replaceChildren(...items.map(row => {
    const tr = document.createElement("tr");
    const title = el("td");
    const button = el("button", row.request_id || "缺少有效请求 ID", "record-link");
    button.type = "button";
    // 缺少唯一标识的行（空 ID 或重复 ID）禁止点击进入详情。
    button.disabled = !row.identifiable;
    button.dataset.traceRequest = row.request_id;
    button.dataset.traceCampaign = row.campaign_id;
    button.setAttribute("aria-pressed", String(row === chosen));
    title.append(button, el("span", [row.method, row.route || "未记录路由"].filter(Boolean).join(" "), "record-route"));
    const rawPayload = row.payload?.raw || row.payload?.decoded || "";
    if (rawPayload) {
      // 列表只展示前 96 个字符并加省略号，完整内容通过 title 悬浮提示查看。
      const snippet = rawPayload.length > 96 ? rawPayload.slice(0, 96) + "…" : rawPayload;
      const payloadNode = el("code", snippet, "record-payload");
      payloadNode.title = rawPayload;
      title.append(payloadNode);
    }
    const server = serverOutcome(row);
    // 服务端结果为 success 时给单元格附加 result-success 类做高亮。
    const serverCell = el("td", resultLabels[server] || "待核验", server === "success" ? "result-success" : "");
    tr.append(title);
    // 网关动作后若有上游状态码，则拼接 “· HTTP xxx” 一并显示。
    const actionText = actions[row.gateway_action] + (row.status ? " · HTTP " + row.status : "");
    for (const value of [labelOf(row), verdict(row), actionText]) {
      tr.append(el("td", value));
    }
    tr.append(serverCell, el("td", eligibleText(row)));
    tr.classList.toggle("selected", row === chosen);
    return tr;
  }));
  if (chosen) {
    // 仅当选中行本身或其数据源发生变化时才重建详情并重新请求报文，避免 2 秒轮询反复闪烁。
    const chosenSignature = JSON.stringify([campaignId, result.source, chosen]);
    if (chosenSignature !== detailSignature) {
      detailSignature = chosenSignature;
      renderDetail(chosen);
    }
  } else {
    detailSignature = "";
    $("reviewDetail").hidden = false;
    badge("traceMode", "标识异常", "warn");
    text("traceEvidence", "本页记录缺少有效请求 ID 或 ID 重复，无法唯一定位详情。");
  }
  // 分页信息：pages 为总页数，page 为从 1 开始的当前页码。
  const pages = Math.ceil(matched / limit);
  const page = offset / limit + 1;
  text("samplePageInfo", (offset + 1) + "–" + (offset + items.length) + " / " + count(matched) + " 条");
  text("samplePageLabel", page + " / " + pages);
  $("sampleFirst").disabled = $("samplePrev").disabled = page <= 1;
  $("sampleLast").disabled = $("sampleNext").disabled = page >= pages;
  $("samplePageSize").value = String(limit);
}

/**
 * 按当前筛选条件、分页与 selection 请求归档列表并渲染页面。
 * @returns {Promise<void>} 不抛出异常；失败时在界面上展示错误提示并清空 result。
 * 后端 API：GET /api/campaigns/{campaignId}/review?category&q&route&status&offset&limit&payload_only[&request_id]。
 * 并发控制：先清除搜索防抖定时器并中止旧 controller；回调时通过 active !== controller 判断是否过期。
 * 一致性校验：响应中的 campaign_id 或任一条目的 campaign_id 与当前轮次不一致时抛错，防止串轮次。
 * 超时：15 秒。
 */
async function load({ silent = false } = {}) {
  clearTimeout(timer);
  controller?.abort();
  controller = null;
  if (!campaignId) {
    if (!silent) showMessage("暂无实验归档。", false, true);
    return;
  }
  // 为本次请求创建独立的 AbortController，后续若发起新请求或搜索输入变化即可中止它。
  const active = new AbortController();
  controller = active;
  if (!silent) showMessage("正在读取请求记录…");
  // 筛选与分页参数统一通过 URLSearchParams 编码，避免关键字中的特殊字符破坏查询串。
  const params = new URLSearchParams({
    category, q: query, route, status, offset, limit, payload_only: payloadOnly ? "1" : "0",
  });
  // 携带选中的 request_id，让后端把对应行放入结果（即使它不在当前页），便于保持详情选中态。
  if (selection) params.set("request_id", selection);
  try {
    // 统一使用 live-review：归档轮次返回评审投影，运行中轮次返回网关实时记录。
    const data = await api("/api/campaigns/" + encodeURIComponent(campaignId) + "/live-review?" + params,
      { signal: AbortSignal.any([active.signal, AbortSignal.timeout(15000)]) });
    if (active !== controller) return;
    // 防御性校验：轮次 ID 必须与请求一致，避免旧轮次响应串入当前视图。
    if (data.campaign_id !== campaignId || !Array.isArray(data.items) || data.items.some(r => r.campaign_id !== campaignId)) {
      throw new Error("轮次不匹配");
    }
    const signature = JSON.stringify(data);
    result = data;
    // 后端可能根据实际数据纠正偏移量（例如越界时回退），因此回写 data.offset。
    offset = data.offset;
    // 后台静默轮询：数据与上次完全一致时不做 DOM 重建，保留滚动位置与焦点。
    if (silent && signature === resultSignature) return;
    resultSignature = signature;
    renderPage();
  } catch (error) {
    // 已被新请求取代的旧请求直接忽略，不覆盖新状态。
    if (active !== controller || error.name === "AbortError") return;
    // 后台静默轮询失败时保留当前已展示的数据，下一轮自动重试。
    if (silent) return;
    result = null;
    resultSignature = "";
    detailSignature = "";
    showMessage("读取失败 · " + error.message, true);
  } finally {
    if (active === controller) controller = null;
  }
}

/**
 * 切换分页并重新加载；会清空当前选中的 request_id。
 * @param {number} [next=0] 目标偏移量（从 0 开始），负数会被裁剪为 0。
 * @returns {void}
 */
function changePage(next = 0) {
  selection = "";
  offset = Math.max(0, next);
  load();
}

/**
 * 按当前筛选条件（不含分页）导出归档样本为 JSONL 文件。
 * @returns {Promise<void>}
 * 后端 API：GET /api/campaigns/{campaignId}/export?category&q&route&status&payload_only；
 * 文件名形如 "{campaignId}-{category}-samples.jsonl"，导出条数取自响应头 X-Export-Count。
 * 副作用：下载期间按钮进入忙碌状态；使用 Blob URL 触发浏览器下载后立即 revoke。
 * 错误处理：非 2xx 时优先解析 JSON 中的 detail 作为错误信息。
 */
async function exportSamples() {
  if (!campaignId) {
    toast("请先选择一轮实验。");
    return;
  }
  // 实时阶段还没有样本归档，只有归档生成后才能导出带真值与标签的样本。
  if (result?.source === "live") {
    toast("实验结束后生成归档，才能导出样本。");
    return;
  }
  const button = $("exportSamples");
  const restoreButton = buttonBusy(button, "导出中…");
  // 导出参数与列表接口保持一致（但不带分页与 request_id），确保导出的就是当前筛选集合。
  const params = new URLSearchParams({
    category, q: query, route, status, payload_only: payloadOnly ? "1" : "0",
  });
  try {
    const response = await fetch("/api/campaigns/" + encodeURIComponent(campaignId) + "/export?" + params);
    if (!response.ok) {
      // 后端错误一般返回 JSON 格式的 detail；解析失败则退回只显示 HTTP 状态码。
      let detail = "HTTP " + response.status;
      try {
        const body = await response.json();
        if (body?.detail) detail = body.detail;
      } catch {}
      throw new Error(detail);
    }
    const blob = await response.blob();
    // 借助临时 <a download> 触发浏览器保存，随后立即释放 Blob URL 防止内存泄漏。
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = campaignId + "-" + category + "-samples.jsonl";
    link.click();
    URL.revokeObjectURL(link.href);
    // 实际导出条数由后端通过响应头 X-Export-Count 告知，缺省按 0 显示。
    const total = response.headers.get("X-Export-Count") || "0";
    toast("已导出 " + total + " 条「" + (categories[category] || category) + "」样本" +
      (payloadOnly ? "（仅含 Payload）" : ""), true);
  } catch (cause) {
    toast("导出失败 · " + cause.message);
  } finally {
    restoreButton();
  }
}

/**
 * 一次性绑定归档视图的全部交互事件（只在首次挂载时调用一次，配合 initialized 标志防止重复绑定）。
 * 绑定内容：导出按钮、表格行点击切换详情、保存标注、分类筛选按钮、路由/状态码下拉框、
 * 搜索框防抖输入、分页按钮（首页/上页/下页/末页）、每页条数、仅看 Payload 开关、重试按钮。
 * @returns {void}
 * 副作用：写入各 DOM 监听器，并在保存标注成功后更新 store 中对应轮次的 review_revision。
 */
function bind() {
  $("exportSamples").addEventListener("click", exportSamples);
  // 事件委托：点击表格中的请求 ID 按钮时切换选中行，并刷新右侧详情；校验轮次防止陈旧按钮串数据。
  $("sampleBody").addEventListener("click", event => {
    const btn = event.target.closest("button[data-trace-request]");
    if (!btn || btn.disabled || !result || btn.dataset.traceCampaign !== campaignId) return;
    selection = btn.dataset.traceRequest;
    // 同步所有按钮/行的选中样式（aria-pressed 与 selected 类）。
    for (const other of $("sampleBody").querySelectorAll("button")) {
      other.setAttribute("aria-pressed", String(other === btn));
      other.closest("tr").classList.toggle("selected", other === btn);
    }
    const row = result.items.find(item => item.request_id === selection);
    if (row) {
      // 手动切换选中行时同步详情签名，避免轮询时重复渲染同一行。
      detailSignature = JSON.stringify([campaignId, result.source, row]);
      renderDetail(row);
    }
    // 窄屏下详情区位于列表下方，选中后滚动到可见位置。
    if (matchMedia("(max-width: 920px)").matches) $("reviewDetail").scrollIntoView({ block: "nearest" });
  });
  // 人工标注保存：三个字段均必填，提交时携带当前 revision 做并发校验。
  $("annotationSave").addEventListener("click", async () => {
    if (!result || !selection) return;
    if (result.source === "live" || !result.revision) {
      text("annotationStatus", "实验结束后生成归档，才能保存人工标注。");
      return;
    }
    const label = $("annotationLabel").value;
    const reviewer = $("annotationReviewer").value.trim();
    const reference = $("annotationReference").value.trim();
    if (!label || !reviewer || !reference) {
      text("annotationStatus", "请填写标签、复核人和依据编号。");
      return;
    }
    const button = $("annotationSave");
    const restoreButton = buttonBusy(button, "保存中…");
    $("annotationStatus").classList.add("loading-message");
    text("annotationStatus", "正在保存标注…");
    try {
      const saved = await api("/api/campaigns/" + encodeURIComponent(campaignId) + "/annotations", {
        method: "POST",
        body: JSON.stringify({
          revision: result.revision, request_id: selection, label, reviewer, reference,
        }),
      });
      // 标注成功后同步 store 中轮次的 review_revision，避免其他视图/后续挂载误判版本过期。
      const state = getState();
      for (const item of [state?.campaign, ...(state?.campaigns || [])]) {
        if (item?.campaign_id === campaignId) item.review_revision = saved.revision;
      }
      // 立即更新本地缓存签名，防止随后的 load 覆盖前被再次判定为需要重载。
      revision = JSON.stringify([campaignId, saved.revision]);
      $("annotationReference").value = "";
      // 清空旧结果强制重新拉取列表，确保新标注、可评分状态与标注历史都从服务端刷新。
      result = null;
      resultSignature = "";
      detailSignature = "";
      await load();
      text("annotationStatus", "标注已追加至历史。");
    } catch (cause) {
      text("annotationStatus", "保存失败 · " + cause.message + "。请重新读取后再试。");
    } finally {
      $("annotationStatus").classList.remove("loading-message");
      restoreButton();
    }
  });
  // 分类筛选按钮同样使用事件委托，点击当前分类时不重复请求。
  $("sampleFilters").addEventListener("click", event => {
    const btn = event.target.closest("[data-filter]");
    if (!btn || btn.dataset.filter === category) return;
    category = btn.dataset.filter;
    changePage();
  });
  // 路由、状态码下拉框切换后回到第一页重新查询。
  $("traceRoute").addEventListener("change", () => { route = $("traceRoute").value; changePage(); });
  $("traceStatus").addEventListener("change", () => { status = $("traceStatus").value; changePage(); });
  // 响应报文的 Raw / 渲染页面切换：渲染模式由沙箱 iframe 承载 HTML，切回 Raw 时清理预览。
  $("traceResponseRaw").addEventListener("click", () => {
    responseMode = "raw";
    renderResponseView();
  });
  $("traceResponseRendered").addEventListener("click", () => {
    if (!isHtmlResponse(currentResponse)) return;
    responseMode = "rendered";
    renderResponseView();
  });
  // 全屏预览：按钮打开占满视口的预览层；退出按钮、点击遮罩或按 Esc 关闭。
  $("traceResponseExpand").addEventListener("click", openResponseLightbox);
  $("responseLightboxClose").addEventListener("click", closeResponseLightbox);
  $("responseLightbox").addEventListener("click", event => {
    if (event.target === $("responseLightbox")) closeResponseLightbox();
  });
  document.addEventListener("keydown", event => {
    if (event.key === "Escape") closeResponseLightbox();
  });
  // 搜索框输入做 250ms 防抖：输入期间先中止在途请求并展示“正在筛选”，避免每次按键都发请求。
  $("sampleQuery").addEventListener("input", () => {
    clearTimeout(timer);
    controller?.abort();
    controller = null;
    query = $("sampleQuery").value.trim();
    showMessage("正在筛选…");
    timer = setTimeout(() => changePage(), 250);
  });
  // 分页按钮：首页回到偏移 0，上/下一页按 limit 步进，末页偏移按 matched 计算并向下对齐到页边界。
  $("sampleFirst").addEventListener("click", () => changePage(0));
  $("samplePrev").addEventListener("click", () => changePage(offset - limit));
  $("sampleNext").addEventListener("click", () => changePage(offset + limit));
  $("sampleLast").addEventListener("click", () => changePage(Math.floor((result.matched - 1) / limit) * limit));
  // 修改每页条数后回到第一页；切换“仅含 Payload”后同样重置分页。
  $("samplePageSize").addEventListener("change", () => { limit = Number($("samplePageSize").value); changePage(); });
  $("samplePayloadOnly").addEventListener("change", () => {
    payloadOnly = $("samplePayloadOnly").checked;
    changePage();
  });
  // 错误态下的重试按钮：重新执行 load 并在期间保持忙碌样式。
  $("archiveRetry").addEventListener("click", async () => {
    const restoreButton = buttonBusy($("archiveRetry"), "重新读取中…");
    try { await load(); } finally { restoreButton(); }
  });
}

/**
 * 停止实时轮询（切换轮次、离开总览或实验结束时调用）。
 * @returns {void}
 */
function clearReviewPolling() {
  clearTimeout(pollTimer);
  pollTimer = null;
  pollCampaign = "";
}

/**
 * 为运行中的实验安排请求复核面板的静默轮询（约每 2 秒刷新一次）。
 * 只有 campaign 处于活跃阶段才排程；页面不可见或已切到其他页面时暂停，
 * 返回总览页后由 mountReview 重新排程。
 * @param {object|null} campaign 当前选中的实验对象。
 * @returns {void}
 */
function scheduleReviewPolling(campaign) {
  const campaignIdNow = campaign?.campaign_id || "";
  if (!campaignIdNow || !LIVE_STAGES.has(campaign.stage)) {
    clearReviewPolling();
    return;
  }
  if (pollTimer && pollCampaign === campaignIdNow) return;
  clearReviewPolling();
  pollCampaign = campaignIdNow;
  pollTimer = setTimeout(async () => {
    pollTimer = null;
    if (pollCampaign !== campaignIdNow) return;
    // 页面隐藏或离开总览时暂停；回到总览后 mountReview 会重新排程。
    if (document.hidden || document.querySelector('[data-page="overview"]')?.hidden) return;
    if (archiveChoice(getState()) !== campaignId) return;
    await load({ silent: true });
    if (pollCampaign !== campaignIdNow) return;
    const fresh = findCampaign(getState(), campaignIdNow);
    if (fresh) scheduleReviewPolling(fresh);
    else clearReviewPolling();
  }, LIVE_POLL_MS);
}

/**
 * 挂载 / 刷新复核视图，由总览页的渲染与显示钩子调用。
 * @param {object|null} [params=null] 路由参数：{ campaignId, requestId }。
 *   campaignId 会先写入归档选择；requestId 会预选对应行。
 * @returns {void}
 * 流程：
 *  1. 首次调用时克隆 #archiveTemplate 到 #traceArchive、预处理表单字段并绑定事件；
 *  2. 应用 campaignId 参数并读取 store 中的当前归档选择与轮次信息；
 *  3. 用 [轮次ID, review_revision, finished_at, stage] 生成缓存签名 key：轮次、版本或阶段变化、
 *     或者路由指定了 requestId 但当前结果里没有该请求时才重新拉取；
 *  4. 轮次切换时重置分类/筛选/分页/搜索框/选中项与下拉框；
 *  5. 实验运行中安排 2 秒静默轮询，实现实时更新。
 */
export function mountReview(params = null) {
  if (!initialized) {
    // 首次挂载：从页面内嵌的 <template id="archiveTemplate"> 克隆完整 DOM，再做表单预处理与事件绑定。
    $("traceArchive").append($("archiveTemplate").content.cloneNode(true));
    initialized = true;
    prepareFields($("traceArchive"));
    bind();
  }
  // 路由显式指定轮次时先写入归档选择，后续 archiveChoice 会优先返回它。
  if (params?.campaignId) chooseArchive(params.campaignId);
  const state = getState();
  const next = archiveChoice(state);
  const campaign = findCampaign(state, next);
  // 缓存签名包含轮次 ID、复核版本号、结束时间与阶段：任一项变化都需要重新加载。
  const key = JSON.stringify([next, campaign?.review_revision, campaign?.finished_at, campaign?.stage]);
  const changedId = next !== campaignId;
  if (changedId) {
    // 切换轮次后所有筛选条件、搜索词、翻页偏移、选中行与下拉框选项都必须复位。
    clearReviewPolling();
    resultSignature = "";
    detailSignature = "";
    category = "all";
    route = status = query = selection = "";
    offset = 0;
    $("sampleQuery").value = "";
    $("sampleFilters").replaceChildren();
    selectOptions($("traceRoute"), [], "全部路由");
    selectOptions($("traceStatus"), [], "全部状态码");
    if ($("samplePayloadOnly")) $("samplePayloadOnly").checked = payloadOnly;
  }
  if (params?.requestId) selection = params.requestId;
  // 版本签名变化，或路由要求定位的 requestId 不在当前结果中时，重置缓存并重新拉取。
  if (revision !== key || (params?.requestId && !result?.items.some(r => r.request_id === selection))) {
    revision = key;
    campaignId = next;
    result = null;
    resultSignature = "";
    load();
  }
  // 活跃阶段持续轮询；非活跃阶段会清除定时器。
  scheduleReviewPolling(campaign);
}
