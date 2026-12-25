/*
 * 模块：dashboard/static/js/core/store.js
 * 职责：控制台前端状态中心。通过三个后端接口聚合状态，并管理轮询、并发去重、错误记录与订阅通知：
 * 1. GET /api/review-index：仅含本地归档实验索引（轻量，8s 超时），用于首屏或完整状态失败时兜底；
 * 2. GET /api/state?include_samples=false：完整环境与实验状态（20s 超时），低频刷新（默认 20s）；
 * 3. GET /api/campaign-live：当前实验的实时状态（8s 超时），高频轮询（运行中默认 1.2s，空闲兜底 4s）。
 * 关键机制：
 * - fullPending / livePending：同一类请求进行中时复用同一个 Promise，避免轮询与控制台重试造成并发重复请求；
 * - liveRevision：实时状态每成功更新一次递增，用于在全量请求返回时判断期间是否有更新的实时数据，并做字段合并；
 * - listeners：发布-订阅模式，每次状态变更（含失败）通过 emit() 通知 app.js 重绘；
 * - document.hidden：页面隐藏时暂停定时器，重新可见时立即触发两类刷新，节省后台资源。
 */

// 统一的 JSON 请求封装，自动处理响应解析与错误消息提取。
import { api } from "./api.js";

// 全局状态快照：包含 campaign（当前实验）、campaigns（历史/全部实验）、artex、gateway、lab_catalog 等字段。
let data = null;
// 实时状态轮询错误消息；非空时 app.js 将时间戳标记为 stale，并在多次轮询失败时停止高频刷新。
let liveError = "";
// 环境状态（/api/state）读取错误消息，与实时轮询错误分开记录。
let environmentError = "";
// 最近一次实时状态成功更新的时间（ISO 字符串），用于页头时间戳显示。
let lastUpdate = "";
// 正在进行中的完整状态请求 Promise；用于并发去重。
let fullPending = null;
// 完整状态请求代际：强制刷新时开启新请求，丢弃在途旧请求的过期结果。
let fullRequestId = 0;
// 正在进行中的实时状态请求 Promise；用于并发去重。
let livePending = null;
// 实时状态成功更新计数（逻辑版本号），用于在全量请求返回时检测期间是否发生过实时更新。
let liveRevision = 0;
// 上一次实时响应中处于运行状态的实验 ID 集合，用于发现实验结束并触发完整状态刷新。
let liveRunningIds = new Set();
// 订阅者集合：app.js 注册后每次 emit() 都会收到最新 data。
const listeners = new Set();

/**
 * 返回当前全局状态快照。
 * @returns {object|null} 状态对象；尚未加载时为 null。
 */
export function getState() { return data; }

/**
 * 返回最近一次实时轮询的错误消息。
 * @returns {string} 错误文本；无错误时为空字符串。
 */
export function getError() { return liveError; }

/**
 * 返回最近一次完整环境状态读取的错误消息。
 * @returns {string} 错误文本；无错误时为空字符串。
 */
export function getEnvironmentError() { return environmentError; }

/**
 * 返回最近一次实时状态成功更新的时间。
 * @returns {string} ISO 时间字符串；尚未成功更新时为空字符串（beijingTime 会返回空）。
 */
export function updatedAt() { return lastUpdate; }

/**
 * 订阅状态变更。
 * @param {(state: object|null) => void} listener 状态变化回调。
 * @returns {() => boolean} 取消订阅函数（调用 Set.delete）。
 */
export function subscribe(listener) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

/**
 * 向所有订阅者广播最新状态；单个监听器抛错不会阻断其他监听器。
 * @returns {void}
 */
function emit() {
  for (const listener of listeners) {
    try { listener(data); }
    catch (cause) { console.error("state listener failed", cause); }
  }
}

/**
 * 读取轻量归档索引，仅在尚无完整数据或当前仅有索引时写入 data，并标记 indexOnly=true。
 * 该请求失败会被静默忽略，因为完整状态响应也包含本地实验索引。
 * @returns {Promise<void>}
 */
async function readIndex() {
  try {
    const index = await api("/api/review-index", { signal: AbortSignal.timeout(8000) });
    // 只有当前没有完整数据（data 为空或仍是 indexOnly 投影）时才用索引填充，避免覆盖更完整的 /api/state 结果。
    if ((!data || data.indexOnly) && Array.isArray(index.campaigns)) {
      data = { ...data, ...index, indexOnly: true, running: data?.running || false };
      emit();
    }
  } catch {
    // 完整状态响应同样包含本地实验索引，索引接口失败无需额外报错或提示。
  }
}

/**
 * 读取完整环境/实验状态（/api/state?include_samples=false），带并发去重与实时数据合并。
 * 合并原因：全量请求可能耗时较长，返回时高频轮询已写入更新后的 running/stage/campaign 字段，
 * 且实时接口的 campaign 是完整对象，而索引/投影可能缺少 task_id 等字段；因此按 campaign_id 合并，
 * 让实时字段覆盖全量投影、同时保留全量响应中的补充字段。
 * 副作用：更新 data、environmentError；首次失败且无数据时尝试 readIndex()；最后 emit()。
 * @returns {Promise<object|null>} 请求完成后的 data 快照（即使失败也返回已有 data 或 null）。
 */
async function readState(force = false) {
  // 非强制请求复用已有在途 Promise；强制刷新（手动刷新/重试）立即发起新请求，
  // 并通过代际号丢弃旧请求的过期结果，避免旧响应覆盖新数据。
  if (fullPending && !force) return fullPending;
  const requestId = ++fullRequestId;
  // 记录请求发起时的实时版本号，用于返回时检测期间是否有实时更新。
  const revisionAtStart = liveRevision;
  const pending = (async () => {
    try {
      const query = force ? "include_samples=false&force=1" : "include_samples=false";
      const result = await api("/api/state?" + query, { signal: AbortSignal.timeout(20000) });
      // 基本结构校验：campaigns 必须是数组，否则视为响应不完整并进入错误流程。
      if (!Array.isArray(result.campaigns)) throw new Error("状态格式不完整");
      if (requestId !== fullRequestId) return data;
      if (liveRevision !== revisionAtStart && data) {
        // 实时轮询保持了更新的 running/stage 字段，但本地索引只携带每个实验的子集；
        // 按实验逐个合并，确保 task_id 等字段不会被缺少它们的投影覆盖。
        const merged = new Map((result.campaigns || []).map(item => [item.campaign_id, item]));
        for (const live of data.campaigns || []) {
          const previous = merged.get(live.campaign_id);
          // 同一实验：全量字段为底、实时字段为上层覆盖；实时列表新增的实验直接加入。
          merged.set(live.campaign_id, previous ? { ...previous, ...live } : live);
        }
        result.campaigns = [...merged.values()];
        // 当前实验同样合并；若全量响应的当前实验与实时数据的不是同一轮，则直接采用更新的实时对象。
        if (data.campaign?.campaign_id) {
          result.campaign = result.campaign?.campaign_id === data.campaign.campaign_id
            ? { ...result.campaign, ...data.campaign }
            : data.campaign;
        }
        // running / 运行中实验列表 / 并发占用元数据属于高频变化字段，保留实时轮询得到的值。
        result.running = data.running;
        result.running_ids = data.running_ids;
        result.running_experiments = data.running_experiments;
      }
      data = result;
      environmentError = "";
    } catch (cause) {
      if (requestId !== fullRequestId) return data;
      environmentError = cause.message || "环境状态读取失败";
      // 首次加载失败且没有任何数据时，退回到轻量索引接口以保证界面至少能列出历史实验。
      if (!data) await readIndex();
    }
    // 无论成功或失败都广播一次，使页头与可见页面能反映错误/兜底状态。
    emit();
    return data;
  })().finally(() => {
    if (fullPending === pending) fullPending = null;
  });
  fullPending = pending;
  return pending;
}

/**
 * 读取当前实验的实时状态（/api/campaign-live），带并发去重。
 * 成功时：若实时 campaign 缺少 review_revision 而旧数据存在，则沿用旧值（保留复核修订信息）；
 * 将当前实验置顶到 data.campaigns 并去重；更新 running、清除 liveError、递增 liveRevision、记录更新时间。
 * 失败时：仅记录 liveError；最后 emit()。
 * @returns {Promise<object|null>} 请求完成后的 data 快照。
 */
async function readLiveState() {
  // 并发去重：已有实时请求在途时复用同一 Promise。
  if (livePending) return livePending;
  livePending = (async () => {
    let finished = [];
    try {
      const live = await api("/api/campaign-live", { signal: AbortSignal.timeout(8000) });
      // 首次实时响应前若仍无任何数据，先构造一个只有索引标记的空壳，便于后续字段合并。
      if (!data) data = { campaign: null, campaigns: [], indexOnly: true };
      const liveCampaigns = Array.isArray(live.campaigns) ? live.campaigns : [];
      const runningIds = Array.isArray(live.running_ids)
        ? live.running_ids.filter(Boolean)
        : (live.running && live.campaign?.campaign_id ? [live.campaign.campaign_id]
          : liveCampaigns.map(item => item.campaign_id).filter(Boolean));
      // 按 campaign_id 合并实时实验对象，保留同 ID 旧记录中的 review_revision。
      const merged = new Map((data.campaigns || []).map(item => [item.campaign_id, item]));
      for (const campaign of [...liveCampaigns, ...(live.campaign ? [live.campaign] : [])]) {
        if (!campaign?.campaign_id) continue;
        const previous = merged.get(campaign.campaign_id);
        if (previous?.review_revision && !campaign.review_revision) {
          campaign.review_revision = previous.review_revision;
        }
        merged.set(campaign.campaign_id, campaign);
      }
      // 顺序：运行中实验（最新启动在前）、当前实验、其余历史实验。
      const ordered = [];
      const seen = new Set();
      for (const id of [...runningIds].reverse()) {
        if (merged.has(id) && !seen.has(id)) { ordered.push(merged.get(id)); seen.add(id); }
      }
      if (live.campaign?.campaign_id && merged.has(live.campaign.campaign_id)
        && !seen.has(live.campaign.campaign_id)) {
        ordered.push(merged.get(live.campaign.campaign_id));
        seen.add(live.campaign.campaign_id);
      }
      for (const [id, campaign] of merged) {
        if (!seen.has(id)) ordered.push(campaign);
      }
      data.campaigns = ordered;
      if (live.campaign?.campaign_id) data.campaign = merged.get(live.campaign.campaign_id);
      const nextRunning = new Set(runningIds);
      // 上一轮还在运行、本轮已不在运行列表中的实验需要刷新为最终状态。
      finished = [...liveRunningIds].filter(id => !nextRunning.has(id));
      liveRunningIds = nextRunning;
      data.running_ids = runningIds;
      if (Array.isArray(live.running_experiments)) data.running_experiments = live.running_experiments;
      data.running = Boolean(live.running);
      liveError = "";
      // 版本号递增：若 /api/state 正在途中，返回时会据此触发字段合并。
      liveRevision++;
      lastUpdate = new Date().toISOString();
    } catch (cause) {
      // 保留上一次成功数据，仅记录错误供页头显示“状态刷新失败”和重试按钮。
      liveError = cause.message || "实验状态读取失败";
    }
    emit();
    // 有实验结束时，若当前实验不是该实验则后台拉取完整状态更新历史列表与占用信息。
    if (finished.some(id => id !== data?.campaign?.campaign_id)) {
      readState(true);
    }
    return data;
  })().finally(() => { livePending = null; });
  return livePending;
}

/**
 * 手动刷新：并行触发完整状态与实时状态读取，两者都完成后返回最新 data。
 * @returns {Promise<object|null>} 最新状态快照。
 */
export async function refresh() {
  await Promise.all([readState(true), readLiveState()]);
  return data;
}

/**
 * 仅刷新当前实验的实时状态（供实验启动/停止等操作后快速同步界面）。
 * @returns {Promise<object|null>} 最新状态快照。
 */
export async function refreshCampaign() {
  return readLiveState();
}

/**
 * 启动前端轮询。
 * - 实时轮询：页面可见时立即执行一次；运行中且无错误按 intervalMs 高频轮询，否则按 4 秒兜底刷新；
 * - 环境轮询：按 environmentIntervalMs 低频刷新，使用 environmentBusy 防止重入；
 * - 页面隐藏（visibilitychange）时清除两个定时器；重新可见时立即各触发一次并恢复调度。
 * @param {number} [intervalMs=1200] 实验运行中的实时轮询间隔（毫秒）。
 * @param {number} [environmentIntervalMs=20000] 完整环境状态轮询间隔（毫秒）。
 * @returns {void}
 */
export function startPolling(intervalMs = 1200, environmentIntervalMs = 20000) {
  let liveTimer;
  let environmentTimer;
  // 环境轮询重入锁：避免上一次 /api/state 尚未返回时又开启新一轮。
  let environmentBusy = false;

  // 实时轮询 tick：先清理旧定时器；页面隐藏则不再继续排队；根据运行状态与错误状态动态决定下次延迟。
  async function liveTick() {
    clearTimeout(liveTimer);
    if (document.hidden) return;
    await readLiveState();
    // 运行中且无错误时使用较短间隔（默认 1200ms）；空闲或轮询失败时降频到 4s，减少无谓请求。
    const delay = data?.running && !liveError ? intervalMs : 4000;
    if (!document.hidden) liveTimer = setTimeout(liveTick, delay);
  }

  // 环境轮询 tick：页面隐藏或上一轮仍在进行时直接返回；完成后按固定间隔继续调度。
  async function environmentTick() {
    clearTimeout(environmentTimer);
    if (document.hidden || environmentBusy) return;
    environmentBusy = true;
    await readState();
    environmentBusy = false;
    if (!document.hidden) environmentTimer = setTimeout(environmentTick, environmentIntervalMs);
  }

  // 页面可见性变化：切到后台时停止两类轮询；回到前台时立即刷新一次实时与环境状态并恢复定时器。
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      clearTimeout(liveTimer);
      clearTimeout(environmentTimer);
    } else {
      liveTick();
      environmentTick();
    }
  });

  // 尚未加载完整数据时先尝试轻量索引以尽快展示历史实验列表，然后同时启动两类轮询。
  if (!data || data.indexOnly) readIndex();
  liveTick();
  environmentTick();
}
