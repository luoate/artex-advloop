import { beijingTime, selectOptions } from "./dom.js";

export function currentCampaignId(state) {
  return state?.campaign?.campaign_id || "";
}

export function findCampaign(state, id) {
  if (!id) return null;
  if (state?.campaign?.campaign_id === id) return state.campaign;
  return (state?.campaigns || []).find((campaign) => campaign.campaign_id === id) || null;
}

let pinnedId = "";

export function chooseArchive(id = "") {
  pinnedId = id;
  const select = document.getElementById("globalCampaign");
  if (select && id && [...select.options].some((option) => option.value === id)) select.value = id;
  const follow = select?.closest(".archive-picker")?.querySelector("[data-follow]");
  if (follow) follow.hidden = !id;
}

export function archiveChoice(state) {
  return pinnedId || currentCampaignId(state) || state?.campaigns?.[0]?.campaign_id || "";
}

export function updateArchivePicker(select, state) {
  const id = archiveChoice(state);
  fillCampaignPicker(select, state, id);
  const follow = select.closest(".archive-picker")?.querySelector("[data-follow]");
  if (follow) follow.hidden = !pinnedId;
  return id;
}

export function bindArchivePicker(select, render) {
  select.addEventListener("change", () => {
    chooseArchive(select.value);
    render();
  });
  select.closest(".archive-picker")?.querySelector("[data-follow]")?.addEventListener("click", () => {
    chooseArchive();
    render();
  });
}

export function fillCampaignPicker(select, state, selectedId) {
  const current = currentCampaignId(state);
  const known = new Map((state?.campaigns || []).map((campaign) => [campaign.campaign_id, campaign]));
  if (state?.campaign?.campaign_id) known.set(state.campaign.campaign_id, state.campaign);
  const ids = new Set([
    current,
    ...known.keys(),
    selectedId,
  ].filter(Boolean));
  selectOptions(
    select,
    [...ids].map((id) => {
      const started = beijingTime(known.get(id)?.started_at || "");
      let title = started ? `${id} · ${started}` : id;
      if (id === current) title += " · 当前轮次";
      return { id, title };
    }),
    "暂无归档",
  );
  if (selectedId && ids.has(selectedId)) select.value = selectedId;
  else if (!ids.has(select.value)) select.value = current || [...ids][0] || "";
  return select.value;
}
