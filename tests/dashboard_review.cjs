// Run with node --test tests/dashboard_review.cjs (Playwright and local Chrome).
// All data and network responses are local fixtures. No dashboard daemon required.
const assert = require("node:assert/strict");
const path = require("node:path");
const test = require("node:test");
const { chromium } = require("playwright");

const root = path.resolve(__dirname, "../dashboard/static");
const campaigns = ["c-a", "c-b"].map(campaign_id => ({
  campaign_id, stage: "done", records_captured: 65, review_revision: "1",
}));
const index = { campaign: campaigns[0], campaigns };

function review(campaign_id, params) {
  const offset = Number(params.get("offset"));
  const limit = Number(params.get("limit"));
  const items = Array.from({ length: 65 }, (_, n) => ({
    campaign_id, request_id: campaign_id + "-" + (n + 1), identifiable: true,
    request_label: "unknown", prediction: { label: "benign" }, evidence: [],
    gateway_action: "unknown", server_outcome: "unknown",
  }));
  return {
    campaign_id, offset, limit, matched: items.length, items: items.slice(offset, offset + limit),
    summary: { present: true, total: 65, pending: 65, legacy_positive: 0, inherited: 65, evidence: 0,
      detection: { known_labels: 0, total: 0, tp: 0, fn: 0, recall: null } },
    routes: [], counts: { all: 65, pending: 65, eligible: 0, blocked: 0, unresolved: 0 },
  };
}

test("archive selection, old rows, stale state, delayed response and retry", async t => {
  const browser = await chromium.launch({ channel: "chrome", headless: true });
  t.after(() => browser.close());
  const page = await browser.newPage();
  page.setDefaultTimeout(5000);
  let fail = false;
  let slow = false;
  let offline = false;
  let releaseState;
  const stateReady = new Promise(resolve => { releaseState = resolve; });
  const errors = [];
  page.on("pageerror", cause => errors.push(cause.message));
  await page.route("**/*", async route => {
    const url = new URL(route.request().url());
    const p = url.pathname;
    if (url.origin !== "http://review.invalid" || route.request().method() !== "GET") {
      errors.push("Unexpected network request");
      return route.abort();
    }
    if (p === "/") return route.fulfill({ path: path.join(root, "index.html") });
    if (/^\/dashboard-assets\/(css|js)\/[a-z/]+\.(css|js)$/.test(p)) {
      return route.fulfill({ path: path.join(root, p.slice("/dashboard-assets/".length)) });
    }
    if (p === "/api/review-index") return route.fulfill({ json: index });
    if (p === "/api/state") {
      assert.equal(url.searchParams.get("include_samples"), "false");
      await stateReady;
      return route.fulfill(offline ? { status: 503, json: {} } : { json: { ...index, artex: {} } });
    }
    const id = p.split("/")[3];
    if (p.endsWith("/overview")) return route.fulfill({ json: { campaign_id: id, phases: [] } });
    if (p.endsWith("/review")) {
      if (id === "c-b" && fail) return route.fulfill({ status: 503, json: { detail: "busy" } });
      if (id === "c-b" && slow) await new Promise(resolve => setTimeout(resolve, 300));
      return route.fulfill({ json: review(id, url.searchParams) });
    }
    errors.push(p);
    return route.abort();
  });
  await page.goto("http://review.invalid/", { waitUntil: "domcontentloaded" });
  const first = page.locator("#sampleBody button").first();
  await first.waitFor();
  assert.equal(await page.isVisible("#pills"), false);
  releaseState();
  await page.locator("#pills").waitFor();
  assert.equal(await page.innerText("#auditScore"), "召回率不可计算");
  await page.click("#sampleLast");
  await page.locator('[data-trace-request="c-a-61"]').click();
  assert.equal(await page.innerText("#traceRequest"), "c-a-61");
  await page.click('[data-view="tasks"]');
  await page.selectOption("#taskCampaign", "c-b");
  await page.click("#taskTrace");
  await first.waitFor();
  assert.equal(await page.inputValue("#traceCampaign"), "c-b");
  assert.equal(await page.innerText("#traceRequest"), "c-b-1");
  await page.click('[data-view="overview"]');
  assert.equal(await page.inputValue("#overviewCampaign"), "c-b");
  await page.selectOption("#overviewCampaign", "c-a");
  await first.waitFor();
  fail = true;
  await page.selectOption("#overviewCampaign", "c-b");
  await page.locator("#archiveRetry").waitFor();
  assert.equal(await page.locator("#sampleBody tr").count(), 0);
  assert.equal(await page.isVisible("#auditContent"), false);
  fail = false;
  await page.click("#archiveRetry");
  await first.waitFor();
  assert.equal(await first.getAttribute("data-trace-request"), "c-b-1");
  await page.selectOption("#overviewCampaign", "c-a");
  await first.waitFor();
  slow = true;
  const delayed = page.waitForRequest(req => req.url().includes("c-b/review"));
  await page.selectOption("#overviewCampaign", "c-b");
  await delayed;
  await page.selectOption("#overviewCampaign", "c-a");
  await first.waitFor();
  await page.waitForTimeout(450);
  assert.equal(await first.getAttribute("data-trace-request"), "c-a-1");
  offline = true;
  await page.evaluate(async () => (await import("/dashboard-assets/js/core/store.js")).refresh());
  await page.locator("#refreshState").waitFor();
  assert.equal(await page.isVisible("#pills"), false);
  offline = false;
  await page.click("#refreshState");
  await page.locator("#pills").waitFor();
  assert.deepEqual(errors, []);
});
