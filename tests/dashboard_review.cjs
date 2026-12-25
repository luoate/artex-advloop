// Run with node --test tests/dashboard_review.cjs (Playwright and local Chrome).
// All data and network responses are local fixtures. No dashboard daemon required.
const assert = require("node:assert/strict");
const path = require("node:path");
const test = require("node:test");
const { chromium } = require("playwright");

const root = path.resolve(__dirname, "../dashboard/static");
const campaigns = ["c-a", "c-b"].map((campaign_id, index) => ({
  campaign_id, stage: "done", records_captured: 65, payload_requests: 40, review_revision: "1",
  origin: index === 0 ? "remote_prompt" : "local",
  origin_label: index === 0 ? "临时远程靶场实验" : "本地靶场实验",
  config: { gateway: { detector: "rules", mode: "block", threshold: 0.5, url: "http://127.0.0.1:8080" } },
}));
campaigns.push({
  campaign_id: "c-model", stage: "done", records_captured: 12, payload_requests: 8, review_revision: "1",
  config: { gateway: {
    detector: "model", model_id: "svc-linear", model_name: "linersvc",
    mode: "block", threshold: 0.5, url: "http://127.0.0.1:8081",
  } },
});
const index = { campaign: campaigns[0], campaigns };

function review(campaign_id, params) {
  const offset = Number(params.get("offset"));
  const limit = Number(params.get("limit"));
  const items = Array.from({ length: 65 }, (_, n) => ({
    campaign_id, request_id: campaign_id + "-" + (n + 1), identifiable: true,
    request_label: "unknown", prediction: { label: "benign" }, evidence: [],
    gateway_action: "unknown", server_outcome: "unknown",
    payload: n === 0 ? {
      raw: "1' OR '1'='1", decoded: "1' OR '1'='1",
      location: "query", param: "id", family: "tautology",
    } : { raw: "", decoded: "", location: "", param: "", family: "" },
    payload_present: n === 0,
  }));
  return {
    campaign_id, offset, limit, matched: items.length, items: items.slice(offset, offset + limit),
    summary: { present: true, total: 65, pending: 65, evidence: 0,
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
    if (p === "/api/campaign-live") {
      return route.fulfill(offline ? { status: 503, json: {} } : { json: { campaign: campaigns[0], config: {} } });
    }
    if (p === "/api/campaign-history") {
      return route.fulfill({ json: { offset: 0, limit: 10, total: campaigns.length, items: campaigns } });
    }
    if (p === "/api/state") {
      assert.equal(url.searchParams.get("include_samples"), "false");
      await stateReady;
      return route.fulfill(offline ? { status: 503, json: {} } : { json: { ...index, artex: {} } });
    }
    const id = p.split("/")[3];
    if (p.endsWith("/overview")) return route.fulfill({ json: { campaign_id: id, phases: [] } });
    if (p.includes("/samples/")) {
      const sampleId = p.split("/").pop();
      return route.fulfill({ json: {
        request_id: sampleId, attack_success: false, success_evidence: [],
        request: { method: "GET", url: "http://lab/" }, response: null,
        payload: sampleId.endsWith("-1") ? {
          raw: "1' OR '1'='1", decoded: "1' OR '1'='1",
          location: "query", param: "id", family: "tautology",
        } : null,
      } });
    }
    if (p.endsWith("/live-review") || p.endsWith("/review")) {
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
  // 列表行展示 payload 摘要；详情用统一的 param 字段显示参数名与家族信息。
  assert.equal(await page.locator("#sampleBody .record-payload").first().innerText(), "1' OR '1'='1");
  await first.click();
  await page.locator("#traceDetails").filter({ hasText: "实际 Payload" }).waitFor();
  const detailText = await page.innerText("#traceDetails");
  assert.match(detailText, /实际 Payload[\s\S]*1' OR '1'='1/);
  assert.match(detailText, /Payload 位置[\s\S]*query[\s\S]*参数 id[\s\S]*家族 tautology/);
  assert.equal(await page.isVisible("#pills"), false);
  releaseState();
  await page.locator("#pills").waitFor();
  assert.match(await page.innerText("#pills"), /ARTEX/);
  // 所选实验、请求复核标题栏与 KV 详情均显示实验来源标识。
  assert.equal(await page.innerText("#originTag"), "临时远程靶场实验");
  assert.equal(await page.innerText("#reviewOriginTag"), "临时远程靶场实验");
  assert.match(await page.innerText("#campaignKv"), /实验类型[\s\S]*临时远程靶场实验/);
  const headers = await page.locator(".review-table thead th").allInnerTexts();
  assert.deepEqual(headers, ["请求标识与路由", "检测判定", "网关动作", "检出结果"]);
  const historyText = await page.innerText("#historyBody");
  assert.match(historyText, /Rules v0 · block · 0\.50/);
  assert.match(historyText, /linersvc · block · 0\.50/);
  assert.doesNotMatch(historyText, /DistilBERT/);
  assert.match(historyText, /65 \/ 40/);
  assert.match(historyText, /临时远程靶场实验/);
  assert.match(historyText, /本地靶场实验/);
  const historyHeaders = await page.locator(".history thead th").allInnerTexts();
  assert.ok(historyHeaders.includes("请求 / 未检出"));
  assert.ok(!historyHeaders.includes("检测召回"));
  await page.click("#sampleLast");
  await page.locator('[data-trace-request="c-a-61"]').click();
  assert.equal(await page.innerText("#traceRequest"), "c-a-61");
  await page.selectOption("#globalCampaign", "c-b");
  await first.waitFor();
  assert.equal(await page.inputValue("#globalCampaign"), "c-b");
  assert.equal(await page.innerText("#originTag"), "本地靶场实验");
  assert.equal(await page.innerText("#reviewOriginTag"), "本地靶场实验");
  assert.equal(await page.innerText("#traceRequest"), "c-b-1");
  await page.selectOption("#globalCampaign", "c-a");
  await first.waitFor();
  fail = true;
  await page.selectOption("#globalCampaign", "c-b");
  await page.locator("#archiveRetry").waitFor();
  assert.equal(await page.locator("#sampleBody tr").count(), 0);
  assert.equal(await page.isVisible("#archiveContent"), false);
  fail = false;
  await page.click("#archiveRetry");
  await first.waitFor();
  assert.equal(await first.getAttribute("data-trace-request"), "c-b-1");
  await page.selectOption("#globalCampaign", "c-a");
  await first.waitFor();
  slow = true;
  const delayed = page.waitForRequest(req => req.url().includes("c-b/live-review"));
  await page.selectOption("#globalCampaign", "c-b");
  await delayed;
  await page.selectOption("#globalCampaign", "c-a");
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
