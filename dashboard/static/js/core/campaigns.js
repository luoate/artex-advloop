/*
 * 模块：dashboard/static/js/core/campaigns.js
 * 职责：管理页头“实验轮次”选择器的状态与选项渲染。维护一个 pinnedId（用户手动固定的归档实验 ID），
 *       未固定时自动跟随 store 当前轮次；并用 WeakMap 记录每个 select 的选项签名，避免轮询重绘时重建 DOM。
 * 关键概念：
 * - currentCampaignId(state)：实时接口返回的当前运行/最新实验 ID；
 * - archiveChoice(state)：页面实际要查看的实验 ID，优先级为 pinnedId > 当前实验 > 历史列表第一条；
 * - 跟随模式：pinnedId 为空字符串时显示“跟随最新”按钮隐藏，新实验自动接管选择。
 */

// 复用 DOM 工具：beijingTime 将 started_at 转为北京时间，selectOptions 负责带签名比较的下拉选项更新。
import { beijingTime, selectOptions } from "./dom.js";

/**
 * 读取状态快照中“当前实验”的 ID。
 * @param {object|null} state 全局状态快照。
 * @returns {string} 当前实验 ID；不存在时返回空字符串。
 */
export function currentCampaignId(state) {
  return state?.campaign?.campaign_id || "";
}

/**
 * 按 ID 在状态快照中查找实验对象，优先命中当前实验（字段更完整），否则在 campaigns 列表中查找。
 * @param {object|null} state 全局状态快照。
 * @param {string} id 目标实验 ID。
 * @returns {object|null} 找到的实验对象；id 为空或未找到时返回 null。
 */
export function findCampaign(state, id) {
  if (!id) return null;
  if (state?.campaign?.campaign_id === id) return state.campaign;
  return (state?.campaigns || []).find((campaign) => campaign.campaign_id === id) || null;
}

// 用户手动固定的实验 ID；空字符串表示“跟随最新”，由 currentCampaignId 决定当前选择。
let pinnedId = "";
// 每个 select 元素对应的选项签名，WeakMap 不阻止 DOM 元素被垃圾回收。
const pickerSignatures = new WeakMap();

/**
 * 设置或清除当前固定的实验 ID，并同步下拉框选中值与“跟随最新”按钮可见性。
 * 副作用：可能修改 #globalCampaign 的 value、更新其外层 [data-follow] 按钮的 hidden 属性。
 * @param {string} [id=""] 要固定的实验 ID；传空表示恢复跟随最新。
 */
export function chooseArchive(id = "") {
  pinnedId = id;
  const select = document.getElementById("globalCampaign");
  // 仅当目标 ID 存在于当前选项列表中时才同步 value，避免暂时把 select 置空。
  if (select && id && [...select.options].some((option) => option.value === id)) select.value = id;
  const follow = select?.closest(".archive-picker")?.querySelector("[data-follow]");
  // 只有处于固定模式（id 非空）时才显示“跟随最新”按钮，供用户一键恢复跟随。
  if (follow) follow.hidden = !id;
}

/**
 * 计算当前应展示的实验 ID：手动固定的实验优先，其次当前轮次，最后退回到历史实验列表首项。
 * @param {object|null} state 全局状态快照。
 * @returns {string} 应选中的实验 ID，可能为空字符串。
 */
export function archiveChoice(state) {
  return pinnedId || currentCampaignId(state) || state?.campaigns?.[0]?.campaign_id || "";
}

/**
 * 将最新状态同步到实验选择器：计算选择目标、填充选项并刷新“跟随最新”按钮显示状态。
 * @param {HTMLSelectElement} select #globalCampaign 元素。
 * @param {object|null} state 全局状态快照。
 * @returns {string} 最终选中的实验 ID（即 archiveChoice 的结果）。
 */
export function updateArchivePicker(select, state) {
  const id = archiveChoice(state);
  fillCampaignPicker(select, state, id);
  const follow = select.closest(".archive-picker")?.querySelector("[data-follow]");
  // 按钮显隐只取决于用户是否固定了历史实验，与当前轮次是否存在无关。
  if (follow) follow.hidden = !pinnedId;
  return id;
}

/**
 * 为实验选择器绑定交互事件：切换下拉选项时固定所选实验；点击“跟随最新”时清除固定并回到自动跟随。
 * @param {HTMLSelectElement} select #globalCampaign 元素。
 * @param {() => void} render 状态变更后的重绘回调（app.js 中用于同步选择器并向页面分发状态）。
 */
export function bindArchivePicker(select, render) {
  // 用户主动选择任一轮次（包括当前轮次）都视为固定，防止后续轮询自动跳回新实验。
  select.addEventListener("change", () => {
    chooseArchive(select.value);
    render();
  });
  // “跟随最新”点击只清空 pinnedId，再交由 archiveChoice 自动选择当前实验。
  select.closest(".archive-picker")?.querySelector("[data-follow]")?.addEventListener("click", () => {
    chooseArchive();
    render();
  });
}

/**
 * 用状态快照中的实验列表重建或更新实验选择器选项。
 * 合并策略：以 campaigns 列表为底，再用更完整的 state.campaign 覆盖同 ID 条目；最终 ID 顺序包含当前实验、
 * 已知实验与 selectedId，去重后保持插入顺序，保证当前实验与选中项始终出现在下拉框中。
 * 性能优化：为 [当前ID, 选中ID, 每个ID及其 started_at] 生成 JSON 签名，签名未变时跳过 DOM 重建，仅校正选中值。
 * @param {HTMLSelectElement} select #globalCampaign 元素。
 * @param {object|null} state 全局状态快照。
 * @param {string} selectedId 期望选中的实验 ID。
 * @returns {string} 校正后的实际选中值。
 */
export function fillCampaignPicker(select, state, selectedId) {
  const current = currentCampaignId(state);
  // Map 以 campaign_id 为键，先放入历史列表，再放入当前实验（后者字段更全，可覆盖同 ID 投影）。
  const known = new Map((state?.campaigns || []).map((campaign) => [campaign.campaign_id, campaign]));
  if (state?.campaign?.campaign_id) known.set(state.campaign.campaign_id, state.campaign);
  // 去重并保持“当前实验、其余已知实验、selectedId”的优先顺序，过滤空 ID。
  const ids = [...new Set([
    current,
    ...known.keys(),
    selectedId,
  ].filter(Boolean))];
  // 签名包含每个选项的 ID 与开始时间：开始时间变化会导致显示文本变化，必须触发重建。
  const signature = JSON.stringify([
    current, selectedId, ids.map((id) => [id, known.get(id)?.started_at || ""]),
  ]);
  // 签名一致时无需重建 option，只修正 select.value，避免轮询期间下拉框闪烁或焦点丢失。
  if (pickerSignatures.get(select) === signature) {
    if (selectedId && ids.includes(selectedId)) select.value = selectedId;
    else if (!ids.includes(select.value)) select.value = current || ids[0] || "";
    return select.value;
  }
  pickerSignatures.set(select, signature);
  // 生成选项：显示“ID · 北京时间开始时间”，若是当前实时轮次则追加“当前轮次”后缀；空列表回退为“暂无归档”。
  selectOptions(
    select,
    ids.map((id) => {
      const started = beijingTime(known.get(id)?.started_at || "");
      let title = started ? `${id} · ${started}` : id;
      if (id === current) title += " · 当前轮次";
      return { id, title };
    }),
    "暂无归档",
  );
  // 重建后重新应用选中值；若原值与目标值都不在选项中，则退回当前实验或第一项。
  if (selectedId && ids.includes(selectedId)) select.value = selectedId;
  else if (!ids.includes(select.value)) select.value = current || ids[0] || "";
  return select.value;
}
