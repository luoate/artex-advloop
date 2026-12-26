// Run with node --test tests/dashboard_history.cjs (Playwright and local Chrome).
// All network responses are local fixtures; no dashboard daemon required.
const assert = require("node:assert/strict");
const path = require("node:path");
const test = require("node:test");
const { chromium } = require("playwright");

const root = path.resolve(__dirname, "../dashboard/static");

const ATTACK_TYPES = [
  { id: "sqli", display_name: "SQL 注入" },
  { id: "xss", display_name: "跨站脚本" },
  { id: "ssrf", display_name: "服务端请求伪造" },
  { id: "csrf", display_name: "跨站请求伪造" },
  { id: "ssti", display_name: "服务端模板注入" },
];

function campaign(campaign_id, attackType) {
  return {
    campaign_id, stage: "done", mode: "simulated", records_captured: 3, payload_requests: 1,
    review_revision: "1", started_at: "2026-12-20T00:00:00+00:00",
    config: {
      lab_id: "sqli-labs",
      attack_type: attackType,
      gateway: { detector: "rules", mode: "block", threshold: 0.5 },
    },
  };
}

test("history selection moves highlight and attack types collapse/expand", async t => {
  const browser = await chromium.launch({ channel: "chrome", headless: true });
  t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  page.setDefaultTimeout(5000);
  const items = [
    campaign("c-many", "sqli, xss, ssrf, csrf, ssti"),
    campaign("c-single", "sqli"),
  ];
  const errors = [];
  let selectedArchive = "";
  page.on("pageerror", cause => errors.push(cause.message));

  await page.route("**/*", async route => {
    const url = new URL(route.request().url());
    const p = url.pathname;
    const method = route.request().method();
    if (url.origin !== "http://review.invalid") {
      errors.push("Unexpected origin: " + url.href);
      return route.abort();
    }
    if (method !== "GET") {
      errors.push("Unexpected request: " + method + " " + p);
      return route.abort();
    }
    if (p === "/") return route.fulfill({ path: path.join(root, "index.html") });
    if (/^\/dashboard-assets\/(css|js)\/[a-z/]+\.(css|js)$/.test(p)) {
      return route.fulfill({ path: path.join(root, p.slice("/dashboard-assets/".length)) });
    }
    const index = { campaign: items[0], campaigns: items };
    if (p === "/api/review-index") return route.fulfill({ json: index });
    if (p === "/api/campaign-live") {
      return route.fulfill({ json: { campaign: items[0], campaigns: items, running: false } });
    }
    if (p === "/api/campaign-history") {
      return route.fulfill({ json: { offset: 0, limit: 10, total: items.length, items } });
    }
    if (p === "/api/state") {
      return route.fulfill({
        json: {
          ...index, artex: { reachable: true, connected: true }, attack_types: ATTACK_TYPES,
          lab_catalog: [], gateway: { ok: true, mode: "block" },
        },
      });
    }
    if (p === "/api/artex/stats") return route.fulfill({ json: {} });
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
  const manyRow = page.locator('[data-history-row="c-many"]');
  const singleRow = page.locator('[data-history-row="c-single"]');
  await manyRow.waitFor();

  // 初始选中第一行；第二行未选中。
  assert.equal(await manyRow.evaluate(el => el.classList.contains("selected")), true);
  assert.equal(await singleRow.evaluate(el => el.classList.contains("selected")), false);
  assert.equal(await manyRow.locator("[data-overview-campaign]").getAttribute("aria-pressed"), "true");

  // 多攻击类型默认折叠为前三项 + “+2”，完整列表不直接显示。
  const attackCell = manyRow.locator(".history-attack-type");
  assert.match(await attackCell.innerText(), /SQL 注入、跨站脚本、服务端请求伪造/);
  assert.equal(await manyRow.locator("[data-toggle-attack-types]").innerText(), "+2");
  assert.doesNotMatch(await attackCell.innerText(), /跨站请求伪造|服务端模板注入/);
  assert.equal(await manyRow.locator("[data-toggle-attack-types]").getAttribute("aria-expanded"), "false");

  // 点击另一行实验 ID：高亮和 aria-pressed 应切换到新行，旧行清除。
  await singleRow.locator("[data-overview-campaign]").click();
  await page.waitForTimeout(100);
  assert.equal(await manyRow.evaluate(el => el.classList.contains("selected")), false);
  assert.equal(await singleRow.evaluate(el => el.classList.contains("selected")), true);
  assert.equal(await manyRow.locator("[data-overview-campaign]").getAttribute("aria-pressed"), "false");
  assert.equal(await singleRow.locator("[data-overview-campaign]").getAttribute("aria-pressed"), "true");

  // 展开攻击类型全部内容，且点击展开按钮不应改变当前选中的实验。
  await manyRow.locator("[data-toggle-attack-types]").click();
  await page.waitForTimeout(100);
  assert.match(await attackCell.innerText(), /SQL 注入、跨站脚本、服务端请求伪造、跨站请求伪造、服务端模板注入/);
  assert.equal(await manyRow.locator("[data-toggle-attack-types]").innerText(), "收起");
  assert.equal(await manyRow.locator("[data-toggle-attack-types]").getAttribute("aria-expanded"), "true");
  assert.equal(await singleRow.evaluate(el => el.classList.contains("selected")), true);

  // 再次点击收起，恢复折叠显示。
  await manyRow.locator("[data-toggle-attack-types]").click();
  await page.waitForTimeout(100);
  assert.equal(await manyRow.locator("[data-toggle-attack-types]").innerText(), "+2");
  assert.doesNotMatch(await attackCell.innerText(), /服务端模板注入/);
  assert.deepEqual(errors, []);
});
