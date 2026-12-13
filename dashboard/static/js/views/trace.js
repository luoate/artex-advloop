import { bindArchivePicker, updateArchivePicker } from "../core/campaigns.js";
import { $ } from "../core/dom.js";
import { getState } from "../core/store.js";
import { mountReview } from "./review.js";

export const id = "trace";

export function init() {
  bindArchivePicker($("traceCampaign"), () => onState(getState()));
}

export function onShow(params) {
  mountReview(id, params);
}

export function onState(state) {
  if (!state) return;
  updateArchivePicker($("traceCampaign"), state);
  mountReview(id);
}
