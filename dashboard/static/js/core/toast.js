/*
 * 模块：dashboard/static/js/core/toast.js
 * 职责：提供全局轻提示（Toast）能力。将消息写入 index.html 末尾的 #toast 容器，通过 show/ok 类控制显隐与配色，
 *       并在 5.2 秒后自动隐藏；连续调用时重置计时器，由最新消息决定关闭时间。
 */

// 保存当前提示的定时器，连续显示时由最新提示决定关闭时间。
let timer = null;

/**
 * 显示一条全局提示。
 * 副作用：修改 #toast 的 textContent 与 className，清除上一次自动隐藏定时器并设置新的 5.2 秒定时器。
 * 注意：#toast 使用 role="status" 与 aria-live="polite"，读屏会播报内容变化；默认错误样式，ok=true 切换为成功样式。
 * @param {string} message 要显示的提示文本（作为纯文本写入，不解析 HTML）。
 * @param {boolean} [ok=false] 是否为成功提示；true 时附加 "ok" 类显示绿色边框。
 * @returns {void}
 */
export function toast(message, ok = false) {
  // 页面没有提示容器时直接返回。
  const node = document.getElementById("toast");
  if (!node) return;
  node.textContent = message;
  node.className = "toast show" + (ok ? " ok" : "");
  // 取消上一次关闭任务，五秒多后隐藏当前提示。
  clearTimeout(timer);
  timer = setTimeout(() => { node.className = "toast"; }, 5200);
}
