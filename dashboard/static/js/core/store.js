import { api } from "./api.js";

let data = null;
let liveError = "";
let environmentError = "";
let lastUpdate = "";
let fullPending = null;
let livePending = null;
let liveRevision = 0;
const listeners = new Set();

export function getState() { return data; }
export function getError() { return liveError; }
export function getEnvironmentError() { return environmentError; }
export function updatedAt() { return lastUpdate; }

export function subscribe(listener) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

function emit() {
  for (const listener of listeners) {
    try { listener(data); }
    catch (cause) { console.error("state listener failed", cause); }
  }
}

async function readIndex() {
  try {
    const index = await api("/api/review-index", { signal: AbortSignal.timeout(8000) });
    if ((!data || data.indexOnly) && Array.isArray(index.campaigns)) {
      data = { ...data, ...index, indexOnly: true, running: data?.running || false };
      emit();
    }
  } catch {
    // The full state response also includes the local campaign index.
  }
}

async function readState() {
  if (fullPending) return fullPending;
  const revisionAtStart = liveRevision;
  fullPending = (async () => {
    try {
      const result = await api("/api/state?include_samples=false", { signal: AbortSignal.timeout(20000) });
      if (!Array.isArray(result.campaigns)) throw new Error("状态格式不完整");
      if (liveRevision !== revisionAtStart && data) {
        // Live polling keeps fresher running/stage fields, but the local index
        // only carries a subset of each campaign. Merge per campaign so fields
        // like task_id are never replaced by a projection that lacks them.
        const merged = new Map((result.campaigns || []).map(item => [item.campaign_id, item]));
        for (const live of data.campaigns || []) {
          const previous = merged.get(live.campaign_id);
          merged.set(live.campaign_id, previous ? { ...previous, ...live } : live);
        }
        result.campaigns = [...merged.values()];
        if (data.campaign?.campaign_id) {
          result.campaign = result.campaign?.campaign_id === data.campaign.campaign_id
            ? { ...result.campaign, ...data.campaign }
            : data.campaign;
        }
        result.running = data.running;
      }
      data = result;
      environmentError = "";
    } catch (cause) {
      environmentError = cause.message || "环境状态读取失败";
      if (!data) await readIndex();
    }
    emit();
    return data;
  })().finally(() => { fullPending = null; });
  return fullPending;
}

async function readLiveState() {
  if (livePending) return livePending;
  livePending = (async () => {
    try {
      const live = await api("/api/campaign-live", { signal: AbortSignal.timeout(8000) });
      if (!data) data = { campaign: null, campaigns: [], indexOnly: true };
      if (live.campaign?.campaign_id) {
        const campaign = live.campaign;
        const previous = (data.campaigns || []).find(item => item.campaign_id === campaign.campaign_id);
        if (previous?.review_revision && !campaign.review_revision) {
          campaign.review_revision = previous.review_revision;
        }
        data.campaign = campaign;
        data.campaigns = [campaign, ...(data.campaigns || []).filter(item => item.campaign_id !== campaign.campaign_id)];
      }
      data.running = Boolean(live.running);
      liveError = "";
      liveRevision++;
      lastUpdate = new Date().toISOString();
    } catch (cause) {
      liveError = cause.message || "实验状态读取失败";
    }
    emit();
    return data;
  })().finally(() => { livePending = null; });
  return livePending;
}

export async function refresh() {
  await Promise.all([readState(), readLiveState()]);
  return data;
}

export async function refreshCampaign() {
  return readLiveState();
}

export function startPolling(intervalMs = 1200, environmentIntervalMs = 20000) {
  let liveTimer;
  let environmentTimer;
  let environmentBusy = false;

  async function liveTick() {
    clearTimeout(liveTimer);
    if (document.hidden) return;
    await readLiveState();
    const delay = data?.running && !liveError ? intervalMs : 4000;
    if (!document.hidden) liveTimer = setTimeout(liveTick, delay);
  }

  async function environmentTick() {
    clearTimeout(environmentTimer);
    if (document.hidden || environmentBusy) return;
    environmentBusy = true;
    await readState();
    environmentBusy = false;
    if (!document.hidden) environmentTimer = setTimeout(environmentTick, environmentIntervalMs);
  }

  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      clearTimeout(liveTimer);
      clearTimeout(environmentTimer);
    } else {
      liveTick();
      environmentTick();
    }
  });

  if (!data || data.indexOnly) readIndex();
  liveTick();
  environmentTick();
}
