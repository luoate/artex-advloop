import { getState } from "./store.js";

const views = new Map();
let active = "";
let activeParams = null;

export function register(name, view) {
  views.set(name, view);
}

export function currentView() {
  return active;
}

export function currentParams() {
  return activeParams;
}

export function showView(name, params = null) {
  const view = views.get(name);
  if (!view) return;
  active = name;
  activeParams = params;
  const campaignPicker = document.getElementById("globalCampaign")?.closest(".archive-picker");
  if (campaignPicker) campaignPicker.hidden = !["overview", "trace"].includes(name);
  for (const button of document.querySelectorAll("[data-view]")) {
    if (button.dataset.view === name) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  for (const page of document.querySelectorAll("[data-page]")) {
    page.hidden = page.dataset.page !== name;
  }
  view.onShow?.(params);
  const state = getState();
  if (state) view.onState?.(state);
}

export function navigate(name, params = null) {
  showView(name, params);
}

export function dispatchState(state) {
  views.get(active)?.onState?.(state);
}
