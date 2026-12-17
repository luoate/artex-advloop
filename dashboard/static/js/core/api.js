/*
 * 模块：dashboard/static/js/core/api.js
 * 职责：封装控制台与后端之间的 JSON HTTP 请求，统一处理请求头、响应解析、非 JSON 错误与 HTTP 错误，
 *       供 core/store.js 与各页面视图通过 api()/post() 调用后端 REST 接口。
 * 约定：接口通常返回 JSON 对象；失败时抛出 Error，其 message 优先取后端 detail/error 字段，便于直接展示给用户。
 */

/**
 * 发起一次 HTTP 请求并解析 JSON 响应。
 * 默认附带 "Content-Type: application/json"；调用方可通过 options 覆盖任意 fetch 配置（如 method、body、signal）。
 * @param {string} path 请求路径（如 "/api/state?include_samples=false"）。
 * @param {RequestInit} [options={}] 透传给 fetch 的选项，浅展开在默认请求头之后，因此可覆盖 headers。
 * @returns {Promise<object>} 解析后的响应体；空响应或非 JSON 成功响应返回 { detail: raw } 或 {}。
 * @throws {Error} HTTP 非 2xx 时抛出，消息优先为 body.detail、其次 body.error，最后回退为 "HTTP <状态码>"。
 */
export async function api(path, options = {}) {
  // 合并默认请求头与调用方选项，调用方可以覆盖请求配置。
  const response = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  // 先按文本读取，避免后端返回空 body 或 HTML 错误页时 response.json() 直接抛解析异常。
  const raw = await response.text();
  // 兼容空响应和非 JSON 错误内容，便于向页面传递服务端提示。
  let body = {};
  try {
    body = raw ? JSON.parse(raw) : {};
  } catch {
    // 非 JSON 响应统一包装为 detail，保持后续错误处理路径一致。
    body = { detail: raw };
  }
  if (!response.ok) {
    // 优先显示服务端给出的错误说明，缺失时显示 HTTP 状态码。
    throw new Error(body.detail || body.error || `HTTP ${response.status}`);
  }
  return body;
}

/**
 * 以 JSON 请求体发起 POST 请求，复用 api() 的请求头与响应/错误处理。
 * @param {string} path 后端接口路径。
 * @param {object} [body] 待序列化的请求体；为 null/undefined 时序列化为空对象 {}。
 * @returns {Promise<object>} api() 返回的解析结果。
 */
export function post(path, body) {
  // 将普通对象序列化为 JSON，复用统一的响应处理逻辑。
  return api(path, { method: "POST", body: JSON.stringify(body ?? {}) });
}
