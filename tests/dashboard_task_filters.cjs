// Run with node --test tests/dashboard_task_filters.cjs (Playwright and local Chrome).
// All data and network responses are local fixtures. No dashboard daemon required.
const assert = require("node:assert/strict");
const path = require("node:path");
const test = require("node:test");
const { chromium } = require("playwright");

const root = path.resolve(__dirname, "../dashboard/static");

const tasks = [
  { task_id: "t-1", artex_task_id: "11", lab_id: "dvwa", attack_type: "sqli",
    stage: "done", task_status: "done" },
  { task_id: "t-2", artex_task_id: "12", lab_id: "dvwa", attack_type: "xss",
    stage: "running", task_status: "running" },
];

function makeCampaign(stage = "running") {
  return {
    campaign_id: "c-multi", stage, mode: "live", origin: "local", origin_label: "本地靶场实验",
    lab_id: "dvwa", attack_type: "sqli, xss",
    task_id: stage === "running" ? "12" : "11", task_status: stage === "running" ? "running" : "done",
    tasks, active_task_id: stage === "running" ? "t-2" : "", selected_task_id: stage === "running" ? "t-2" : "t-1",
    started_at: "2026-12-25T08:00:00+00:00", finished_at: stage === "running" ? "" : "2026-12-25T08:30:00+00:00",
    records_captured: 2, payload_requests: 1, review_revision: stage === "running" ? "live" : "archive",
    detection_summary: { requests: 2, detected: 0, undetected: 2, detection_rate: 0 },
    config: {
      lab_id: "dvwa", attack_type: "sqli, xss",
      targets: [{ lab_id: "dvwa", attack_types: ["sqli", "xss"] }],
      gateway: { detector: "rules", mode: "block", threshold: 0.5, url: "http://127.0.0.1:8082" },
      timeout_min: 20,
    },
    flags: [],
  };
}

const rows = [
  { campaign_id: "c-multi", request_id: "r-flag", identifiable: true, task_id: "t-1", lab_id: "dvwa",
    attack_type: "sqli", method: "GET", route: "/x", payload: { raw: "1'", decoded: "1'", location: "query", param: "id", family: "" },
    payload_present: true, flag_found: true, flag_value: "FLAG{deadbeef01234567}", flag_with_payload: true,
    undetected: true, detected: false, detection_error: false,
    prediction: { label: "benign", attack_type: "sqli", score: 0, scores: { sqli: 0 } },
    gateway_action: "forwarded", status: 200, server_outcome: "undetected", evidence: [], has_evidence: false },
  { campaign_id: "c-multi", request_id: "r-plain", identifiable: true, task_id: "t-2", lab_id: "dvwa",
    attack_type: "xss", method: "GET", route: "/y", payload: { raw: "alert(1)", decoded: "alert(1)", location: "query", param: "q", family: "" },
    payload_present: true, flag_found: false, flag_value: "", flag_with_payload: false,
    undetected: true, detected: false, detection_error: false,
    prediction: { label: "benign", attack_type: "xss", score: 0, scores: { xss: 0 } },
    gateway_action: "forwarded", status: 200, server_outcome: "undetected", evidence: [], has_evidence: false },
  { campaign_id: "c-multi", request_id: "r-stored", identifiable: true, task_id: "t-1", lab_id: "dvwa",
    attack_type: "sqli", method: "GET", route: "/stored", payload: { raw: "", decoded: "", location: "", param: "", family: "" },
    payload_present: false, flag_found: true, flag_value: "FLAG{deadbeef01234567}", flag_with_payload: false,
    undetected: true, detected: false, detection_error: false,
    prediction: { label: "benign", attack_type: "sqli", score: 0, scores: { sqli: 0 } },
    gateway_action: "forwarded", status: 200, server_outcome: "undetected", evidence: [], has_evidence: false },
];

test("request records task/flag filters and overview task selectors", async t => {
  const browser = await chromium.launch({ channel: "chrome", headless: true });
  t.after(() => browser.close());
  const page = await browser.newPage();
  page.setDefaultTimeout(6000);
  const errors = [];
  page.on("pageerror", (cause) => errors.push(cause.message));

  let campaign = makeCampaign("running");
  const reviewQueries = [];
  const graphTasks = [];
  const overviewTasks = [];
  const artexTasks = [];
  const tokenPosts = [];

  await page.route("**/*", async (route) => {
    const url = new URL(route.request().url());
    const p = url.pathname;
    const method = route.request().method();
    if (url.origin !== "http://review.invalid") {
      errors.push("Unexpected origin: " + url.href);
      return route.abort();
    }
    if (method === "POST" && /^\/api\/campaigns\/[^/]+\/token-usage$/.test(p)) {
      tokenPosts.push(url.searchParams.get("task") || "");
      const task = url.searchParams.get("task") || "";
      return route.fulfill({ json: {
        task_id: task === "t-1" ? "11" : "12", internal_task_id: task,
        recorded_at: "2026-12-25T08:10:00+00:00",
        input_tokens: 10, output_tokens: 5, cache_read_tokens: 0, cache_write_tokens: 0,
        sessions: [], workers: [],
      } });
    }
    if (method !== "GET") {
      errors.push("Unexpected request: " + method + p);
      return route.abort();
    }
    if (p === "/") return route.fulfill({ path: path.join(root, "index.html") });
    if (/^\/dashboard-assets\/(css|js)\/[a-z/]+\.(css|js)$/.test(p)) {
      return route.fulfill({ path: path.join(root, p.slice("/dashboard-assets/".length)) });
    }
    if (p === "/api/review-index") return route.fulfill({ json: { campaign, campaigns: [campaign] } });
    if (p === "/api/campaign-live") {
      return route.fulfill({ json: {
        campaign, campaigns: campaign.stage === "running" ? [campaign] : [],
        running: campaign.stage === "running", running_ids: campaign.stage === "running" ? [campaign.campaign_id] : [],
        running_experiments: campaign.stage === "running" ? [{
          campaign_id: campaign.campaign_id, origin: "local", origin_label: "本地靶场实验",
          stage: "running", labs: ["dvwa"], remote: false,
        }] : [],
      } });
    }
    if (p === "/api/campaign-history") {
      return route.fulfill({ json: { offset: 0, limit: 10, total: 1, items: [campaign] } });
    }
    if (p === "/api/state") {
      return route.fulfill({ json: {
        artex: { connected: true, reachable: true, initialized: true, llm: { configured: true, model: "fake" } },
        lab_catalog: [{ lab_id: "dvwa", name: "DVWA", catalog_status: "integrated", can_run: true, running: false, attack_types: ["sqli", "xss"] }],
        attack_types: [{ id: "sqli", display_name: "SQL 注入" }, { id: "xss", display_name: "跨站脚本" }],
        gateway: { ok: true, mode: "block", detector: "rules", threshold: 0.5 },
        running: campaign.stage === "running", running_ids: campaign.stage === "running" ? [campaign.campaign_id] : [],
        running_experiments: campaign.stage === "running" ? [{
          campaign_id: campaign.campaign_id, origin: "local", origin_label: "本地靶场实验",
          stage: "running", labs: ["dvwa"], remote: false,
        }] : [],
        campaign, campaigns: [campaign], samples: [], targets: {},
      } });
    }
    if (p === "/api/artex/stats") {
      const task = url.searchParams.get("task") || "";
      artexTasks.push(task);
      return route.fulfill({ json: {
        engine_mode: "exploring", active_task: { id: task, status: "running" }, exploration: {}, assets: 0,
        task_detail: task ? { task: { id: task, status: "running" }, goals: [], findings: [], activity: [] } : null,
      } });
    }
    if (p === "/api/remote/prompt") return route.fulfill({ json: { prompt: "p", gateway: "" } });
    const id = p.split("/")[3];
    if (p.endsWith("/graph")) {
      const task = url.searchParams.get("task") || "";
      graphTasks.push(task);
      return route.fulfill({ json: {
        campaign_id: id, task_id: task === "t-1" ? "11" : "12", internal_task_id: task,
        lab_id: "dvwa", attack_type: task === "t-1" ? "sqli" : "xss", nodes: [], edges: [],
      } });
    }
    if (p.endsWith("/overview")) {
      const task = url.searchParams.get("task") || "";
      overviewTasks.push(task);
      return route.fulfill({ json: {
        campaign_id: id, task_id: task === "t-1" ? "11" : "12", internal_task_id: task,
        token_usage: null, phases: [], lab: "dvwa",
      } });
    }
    if (p.endsWith("/live-review")) {
      reviewQueries.push(new URLSearchParams(url.searchParams));
      const task = url.searchParams.get("task_id") || "";
      const flagOnly = url.searchParams.get("flag_found") === "1";
      const flagSource = url.searchParams.get("flag_source") || "";
      let matched = rows.filter(row => !task || row.task_id === task);
      if (flagOnly) matched = matched.filter(row => row.flag_found);
      if (flagSource === "payload") matched = matched.filter(row => row.flag_with_payload);
      if (flagSource === "stored") matched = matched.filter(row => row.flag_found && !row.flag_with_payload);
      return route.fulfill({ json: {
        campaign_id: id, available: true, source: campaign.stage === "running" ? "live" : "archive",
        tasks: campaign.tasks, active_task_id: campaign.active_task_id,
        summary: { present: true, total: matched.length }, routes: ["/x", "/y"], statuses: ["200"],
        scope_total: matched.length, counts: { all: matched.length, undetected: matched.length, detected: 0 },
        matched: matched.length, offset: 0, limit: 10, items: matched,
      } });
    }
    if (p.includes("/samples/")) {
      return route.fulfill({ json: {
        request_id: p.split("/").pop(), attack_success: false, success_evidence: [],
        request: { method: "GET", url: "http://lab/x" }, response: null,
        payload: { raw: "1'", decoded: "1'", location: "query", param: "id", family: "" },
        flag_found: true, flag_value: "FLAG{deadbeef01234567}",
      } });
    }
    errors.push("Unexpected path: " + p);
    return route.abort();
  });

  await page.goto("http://review.invalid/", { waitUntil: "domcontentloaded" });
  await page.locator("#sampleBody button").first().waitFor();
  assert.equal(await page.innerText("#archivePanel .panel-title h3"), "请求记录");

  // 运行中默认展示当前运行任务 t-2，并同步三个总览任务选择器。
  assert.equal(await page.inputValue("#sampleTask"), "t-2");
  assert.deepEqual(reviewQueries.at(-1).get("task_id"), "t-2");
  await page.waitForFunction(() => document.querySelectorAll("#overviewGraphTask option").length === 2);
  assert.equal(await page.inputValue("#overviewGraphTask"), "t-2");
  assert.equal(await page.inputValue("#overviewArtexTask"), "t-2");
  assert.equal(await page.inputValue("#overviewTokenTask"), "t-2");
  assert.ok(graphTasks.includes("t-2"));
  assert.ok(artexTasks.includes("12"));

  // 请求记录按任务筛选到 t-1，再筛选拿到 Flag 的请求。
  await page.selectOption("#sampleTask", "t-1");
  await page.waitForFunction(() =>
    [...document.querySelectorAll("#sampleBody button")].some(node => node.textContent === "r-flag"));
  assert.equal(reviewQueries.at(-1).get("task_id"), "t-1");
  await page.check("#sampleFlagOnly");
  await page.waitForFunction(() => [...document.querySelectorAll("#sampleBody .record-flag")].length === 2);
  assert.equal(reviewQueries.at(-1).get("flag_found"), "1");
  // 开启 Flag 筛选时自动取消“仅含 Payload”，否则无 Payload 的 Flag 命中会被隐藏。
  assert.equal(await page.isChecked("#samplePayloadOnly"), false);
  assert.equal(reviewQueries.at(-1).get("payload_only"), "0");
  assert.equal(await page.isVisible("#sampleFlagSource"), true);
  // 桌面宽度下筛选工具条保持单行，避免分类按钮与筛选控件拆成上下两行。
  assert.ok(await page.evaluate(() =>
    document.querySelector("#archivePanel .sample-toolbar").getBoundingClientRect().height <= 64));
  const flagText = await page.innerText("#sampleBody");
  assert.match(flagText, /含 Flag/);
  assert.match(flagText, /含 Flag · 非 Payload/);

  // 按 Flag 来源只保留本请求带 Payload 的命中。
  await page.selectOption("#sampleFlagSource", "payload");
  await page.waitForFunction(() => [...document.querySelectorAll("#sampleBody .record-flag")].length === 1);
  assert.equal(reviewQueries.at(-1).get("flag_source"), "payload");
  assert.match(await page.innerText("#sampleBody"), /r-flag/);
  assert.doesNotMatch(await page.innerText("#sampleBody"), /r-stored/);

  await page.uncheck("#sampleFlagOnly");
  await page.waitForFunction(() => document.getElementById("sampleFlagSource")?.hidden === true);
  assert.equal(await page.isVisible("#sampleFlagSource"), false);
  await page.waitForFunction(() => document.getElementById("sampleTask")?.value === "t-1");
  assert.equal(reviewQueries.at(-1).get("flag_source"), "");

  // 总览任务选择器联动：切到 t-1 后图谱/ARTEX/Token 都按任务 t-1 请求。
  await page.selectOption("#overviewGraphTask", "t-1");
  await page.waitForFunction(() =>
    [...document.querySelectorAll("#overviewTokenTask")].every(node => node.value === "t-1"));
  assert.equal(await page.inputValue("#overviewArtexTask"), "t-1");
  assert.ok(graphTasks.includes("t-1"));
  assert.ok(overviewTasks.includes("t-1"));
  assert.ok(artexTasks.includes("11"));

  // 实验结束后默认回到展示全部请求。
  campaign = makeCampaign("stopped");
  await page.evaluate(async () => (await import("/dashboard-assets/js/core/store.js")).refresh());
  await page.waitForFunction(() => document.getElementById("sampleTask")?.value === "");
  await page.waitForFunction(() =>
    [...document.querySelectorAll("#sampleBody button")].some(node => node.textContent === "r-plain"));
  assert.equal(reviewQueries.at(-1).get("task_id"), "");
  assert.deepEqual(errors, []);
});
