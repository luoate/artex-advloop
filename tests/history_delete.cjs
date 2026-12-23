// Run with node --test tests/history_delete.cjs (Playwright and local Chrome).
// All network responses are local fixtures; no dashboard daemon required.
const assert = require("node:assert/strict");
const path = require("node:path");
const test = require("node:test");
const { chromium } = require("playwright");

const root = path.resolve(__dirname, "../dashboard/static");

function campaign(campaign_id) {
  return {
    campaign_id, stage: "done", mode: "simulated", records_captured: 3, payload_requests: 1,
    review_revision: "1", started_at: "2026-12-20T00:00:00+00:00",
    config: { gateway: { detector: "rules", mode: "block", threshold: 0.5 } },
  };
}

test("history delete asks for confirmation and refreshes the list", async t => {
  const browser = await chromium.launch({ channel: "chrome", headless: true });
  t.after(() => browser.close());
  const page = await browser.newPage();
  page.setDefaultTimeout(5000);
  let items = [campaign("c-del"), campaign("c-keep")];
  const deletes = [];
  const errors = [];
  let nextDialog = "accept";
  const dialogMessages = [];
  page.on("pageerror", cause => errors.push(cause.message));
  page.on("dialog", async dialog => {
    dialogMessages.push(dialog.message());
    if (nextDialog === "accept") await dialog.accept();
    else await dialog.dismiss();
  });
  await page.route("**/*", async route => {
    const url = new URL(route.request().url());
    const p = url.pathname;
    const method = route.request().method();
    if (url.origin !== "http://review.invalid") {
      errors.push("Unexpected origin: " + url.href);
      return route.abort();
    }
    if (method === "DELETE" && /^\/api\/campaigns\/c-[A-Za-z0-9_-]+$/.test(p)) {
      const id = p.split("/").pop();
      deletes.push(id);
      items = items.filter(item => item.campaign_id !== id);
      return route.fulfill({ json: { ok: true, campaign_id: id } });
    }
    if (method !== "GET") {
      errors.push("Unexpected request: " + method + " " + p);
      return route.abort();
    }
    if (p === "/") return route.fulfill({ path: path.join(root, "index.html") });
    if (/^\/dashboard-assets\/(css|js)\/[a-z/]+\.(css|js)$/.test(p)) {
      return route.fulfill({ path: path.join(root, p.slice("/dashboard-assets/".length)) });
    }
    const index = { campaign: items[0] || null, campaigns: items };
    if (p === "/api/review-index") return route.fulfill({ json: index });
    if (p === "/api/campaign-live") {
      return route.fulfill({ json: { campaign: items[0] || null, config: {} } });
    }
    if (p === "/api/campaign-history") {
      return route.fulfill({ json: { offset: 0, limit: 10, total: items.length, items } });
    }
    if (p === "/api/state") return route.fulfill({ json: { ...index, artex: {} } });
    const id = p.split("/")[3];
    if (p.endsWith("/overview")) return route.fulfill({ json: { campaign_id: id, phases: [] } });
    if (p.endsWith("/live-review") || p.endsWith("/review")) {
      return route.fulfill({ json: {
        campaign_id: id, offset: 0, limit: 10, matched: 0, items: [],
        summary: { present: false, total: 0, pending: 0, evidence: 0,
          detection: { known_labels: 0, total: 0, tp: 0, fn: 0, recall: null } },
        routes: [], counts: { all: 0, pending: 0, eligible: 0, blocked: 0, unresolved: 0 },
      } });
    }
    if (p.includes("/samples/")) {
      return route.fulfill({ status: 404, json: { detail: "not found" } });
    }
    errors.push(p);
    return route.abort();
  });

  await page.goto("http://review.invalid/", { waitUntil: "domcontentloaded" });
  const deleteButton = page.locator('[data-delete-campaign="c-del"]');
  await deleteButton.waitFor();
  assert.equal(await page.locator(".history thead th").last().innerText(), "操作");

  nextDialog = "dismiss";
  await deleteButton.click();
  await page.waitForTimeout(100);
  assert.equal(deletes.length, 0);
  assert.match(dialogMessages.at(-1), /确定删除/);
  assert.equal(await deleteButton.isEnabled(), true);

  nextDialog = "accept";
  await deleteButton.click();
  await page.locator('[data-history-row="c-del"]').waitFor({ state: "detached" });
  assert.deepEqual(deletes, ["c-del"]);
  assert.equal(await page.locator('[data-history-row="c-keep"]').count(), 1);
  assert.equal(await page.locator('[data-delete-campaign="c-del"]').count(), 0);
  assert.deepEqual(errors, []);
});
