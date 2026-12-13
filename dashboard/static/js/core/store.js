import { api } from "./api.js";

let data = null;
let error = "";
let lastUpdate = "";
let pending = null;
const listeners = new Set();

export function getState() { return data; }
export function getError() { return error; }
export function updatedAt() { return lastUpdate; }

export function subscribe(listener) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

function emit() {
  for (const listener of listeners) {
    try {
      listener(data);
    } catch (cause) {
      console.error("state listener failed", cause);
    }
  }
}

async function readIndex() {
  try {
    const index = await api("/api/review-index", { signal: AbortSignal.timeout(8000) });
    if ((!data || data.indexOnly) && Array.isArray(index.campaigns)) {
      data = { ...index, indexOnly: true };
      emit();
    }
  } catch {
    // The normal state response also carries the archive index.
  }
}

async function readState() {
  if (!data || data.indexOnly) readIndex();
  try {
    const result = await api("/api/state?include_samples=false", { signal: AbortSignal.timeout(20000) });
    if (!Array.isArray(result.campaigns)) throw new Error("状态格式不完整");
    data = result;
    lastUpdate = new Date().toISOString();
    error = "";
  } catch (cause) {
    error = cause.message || "读取失败";
  }
  emit();
  return data;
}

export function refresh() {
  if (!pending) pending = readState().finally(() => { pending = null; });
  return pending;
}

export function startPolling(intervalMs = 2500) {
  let timer;
  async function tick() {
    clearTimeout(timer);
    if (document.hidden) return;
    await refresh();
    clearTimeout(timer);
    if (!document.hidden) timer = setTimeout(tick, data?.running && !error ? intervalMs : 15000);
  }
  document.addEventListener("visibilitychange", tick);
  tick();
}
