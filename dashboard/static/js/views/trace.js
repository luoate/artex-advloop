import { mountReview } from "./review.js";

export const id = "trace";

export function onShow(params) {
  mountReview(params);
}

export function onState() {
  mountReview();
}
