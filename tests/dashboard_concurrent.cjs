// Run with node --test tests/dashboard_concurrent.cjs (Playwright and local Chrome).
// All data and network responses are local fixtures. No dashboard daemon required.
const assert = require("node:assert/strict");
const path = require("node:path");
const test = require("node:test");
const { chromium } = require("playwright");

const root = path.resolve(__dirname, "../dashboard/static");

function campaign(id, origin, originLabel, labId, attackType) {
  return {
    campaign_id: id, stage: "running", mode: "live",
    origin, origin_label: originLabel,
    lab_id: labId, attack_type: attackType,
    started_at: "2026-12-25T08:00:00+00:00",
    records_captured: 3, payload_requests: 1, review_revision: "live",
    config: {
      lab_id: labId, attack_type: attackType,
      targets: [{ lab_id: labId, attack_types: attackType ? [attackType] : [] }],
      gateway: { detector: "rules", mode: "block", threshold: 0.5, url: "http://127.0.0.1:8086" },
      timeout_min: 30,
    },
  };
}

function remoteCampaign(id = "c-remote") {
  return campaign(id, "remote_prompt", "临时远程靶场实验", "remote", "");
}

function localCampaign(id = "c-local") {
  const value = campaign(id, "local", "本地靶场实验", "dvwa", "sqli");
  value.flags = [{
    lab_id: "dvwa", value: "FLAG{0123456789abcdef}", status: "injected",
    injected_at: "2026-12-25T08:00:05+00:00", error: "",
  }];
  return value;
}

function runningMeta(item) {
  return {
    campaign_id: item.campaign_id,
    origin: item.origin,
    origin_label: item.origin_label,
    stage: item.stage,
    labs: (item.config.targets || []).map((target) => target.lab_id),
    remote: item.origin !== "local",
  };
}

function stateFor(current, running) {
  return {
    artex: { connected: true, reachable: true, initialized: true, llm: { configured: true, model: "fake" } },
    lab_catalog: [{
      lab_id: "dvwa", name: "DVWA", catalog_status: "integrated", can_run: true,
      running: false, attack_types: ["sqli"],
    }],
    attack_types: [{ id: "sqli", display_name: "SQL 注入" }],
    gateway: { ok: true, mode: "block", detector: "rules", threshold: 0.5 },
    running: running.length > 0,
    running_ids: running.map((item) => item.campaign_id),
    running_experiments: running.map(runningMeta),
    campaign: current,
    campaigns: [current, ...running.filter((item) => item.campaign_id !== current.campaign_id)],
    samples: [],
    targets: {},
  };
}

async function mount(page, { current, running, stopped }) {
  const errors = [];
  const state = stateFor(current, running);
  page.on("pageerror", (cause) => errors.push(cause.message));
  await page.route("**/*", async (route) => {
    const url = new URL(route.request().url());
    const p = url.pathname;
    const method = route.request().method();
    if (url.origin !== "http://review.invalid" || errors.some((item) => item.startsWith("Unexpected"))) {
      errors.push("Unexpected origin: " + url.href);
      return route.abort();
    }
    if (method === "POST" && /^\/api\/campaigns\/[^/]+\/stop$/.test(p)) {
      const id = p.split("/")[3];
      stopped.push(id);
      return route.fulfill({ json: { ok: true, experiment_id: id } });
    }
    if (method === "POST" && p === "/api/flag/prompt-preview") {
      return route.fulfill({ json: { prompts: [] } });
    }
    if (method !== "GET") {
      errors.push("Unexpected request: " + method + " " + p);
      return route.abort();
    }
    if (p === "/" || p === "/remote") return route.fulfill({ path: path.join(root, "index.html") });
    if (/^\/dashboard-assets\/(css|js)\/[a-z/]+\.(css|js)$/.test(p)) {
      return route.fulfill({ path: path.join(root, p.slice("/dashboard-assets/".length)) });
    }
    if (p === "/api/review-index") {
      return route.fulfill({ json: { campaign: current, campaigns: state.campaigns } });
    }
    if (p === "/api/campaign-live") {
      return route.fulfill({ json: {
        campaign: current,
        campaigns: running,
        running: running.length > 0,
        running_ids: state.running_ids,
        running_experiments: state.running_experiments,
      } });
    }
    if (p === "/api/campaign-history") {
      return route.fulfill({ json: { offset: 0, limit: 10, total: state.campaigns.length, items: state.campaigns } });
    }
    if (p === "/api/state") return route.fulfill({ json: state });
    if (p === "/api/artex/stats") {
      return route.fulfill({ json: { engine_mode: "idle", active_task: {}, exploration: {}, assets: 0 } });
    }
    if (p === "/api/remote/prompt") {
      return route.fulfill({ json: { prompt: "远程直连提示词", gateway: "http://172.22.160.1:8086" } });
    }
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
    if (p.includes("/samples/")) return route.fulfill({ status: 404, json: { detail: "not found" } });
    errors.push("Unexpected path: " + p);
    return route.abort();
  });
  return errors;
}

test("concurrent local and remote experiments show switch entry, separate stop and busy hints", async t => {
  const browser = await chromium.launch({ channel: "chrome", headless: true });
  t.after(() => browser.close());
  const page = await browser.newPage();
  page.setDefaultTimeout(5000);
  page.on("dialog", (dialog) => dialog.accept());
  const remote = remoteCampaign();
  const local = localCampaign();
  const stopped = [];
  // current 为本地实验（最近启动），远程实验同时在运行。
  const errors = await mount(page, { current: local, running: [remote, local], stopped });
  await page.goto("http://review.invalid/", { waitUntil: "domcontentloaded" });

  // 靶场入口切换与两边运行中计数。
  await page.locator("#labModeRemoteCount").waitFor();
  assert.equal(await page.getAttribute("#labModeLocal", "aria-current"), "page");
  assert.equal(await page.getAttribute("#labModeRemote", "aria-current"), null);
  assert.equal(await page.getAttribute("#labModeRemote", "href"), "/remote");
  assert.equal(await page.innerText("#labModeLocalCount"), "运行中 1");
  assert.equal(await page.innerText("#labModeRemoteCount"), "运行中 1");

  // 所选本地实验：显示停止按钮与其他运行中实验提示。
  await page.waitForFunction(() => !document.getElementById("openCampaign").disabled);
  assert.equal(await page.innerText("#originTag"), "本地靶场实验");
  assert.equal(await page.isVisible("#runStop"), true);
  assert.equal(await page.isEnabled("#runStop"), true);
  assert.match(await page.innerText("#overviewRunNotice"), /c-remote（临时远程靶场实验）/);
  // 所选实验展示自动注入的 flag 与注入状态；远程实验没有 flag 区域。
  assert.equal(await page.isVisible("#campaignFlagsPanel"), true);
  assert.match(await page.innerText("#campaignFlagsSummary"), /1\/1 已注入/);
  await page.click("#campaignFlagsPanel summary");
  assert.match(await page.innerText("#campaignFlags"), /dvwa[\s\S]*已注入[\s\S]*FLAG\{0123456789abcdef\}/);
  const historyText = await page.innerText("#historyBody");
  assert.match(historyText, /c-remote\s+临时远程靶场实验/);
  assert.match(historyText, /c-local\s+本地靶场实验/);

  // 并发运行期间仍可打开新建实验；已占用的 dvwa 会提示冲突并禁用启动。
  await page.click("#openCampaign");
  await page.locator("#campaignDialog").waitFor();
  const dvwa = page.locator('#labMatrix input[data-lab="dvwa"]');
  await dvwa.waitFor();
  await dvwa.check();
  assert.match(await page.innerText("#flagMatrixHint"), /靶场 dvwa 正被运行中的实验占用/);
  assert.equal(await page.isDisabled("#runStart"), true);
  await page.click("#campaignDialogClose");

  // 切换到远程实验后，停止按钮只停止该实验。
  await page.selectOption("#globalCampaign", "c-remote");
  await page.waitForFunction(() => document.getElementById("originTag")?.textContent === "临时远程靶场实验");
  assert.equal(await page.isVisible("#campaignFlagsPanel"), false);
  assert.equal(await page.isVisible("#runStop"), true);
  assert.match(await page.innerText("#overviewRunNotice"), /c-local（本地靶场实验）/);
  await page.click("#runStop");
  await page.waitForFunction(() => document.getElementById("originTag")?.textContent === "临时远程靶场实验");
  await page.waitForTimeout(100);
  assert.deepEqual(stopped, ["c-remote"]);
  assert.deepEqual(errors, []);
});

test("remote entry switches routes and blocks a second remote experiment while local stays free", async t => {
  const browser = await chromium.launch({ channel: "chrome", headless: true });
  t.after(() => browser.close());
  const page = await browser.newPage();
  page.setDefaultTimeout(5000);
  const remote = remoteCampaign();
  const stopped = [];
  const errors = await mount(page, { current: remote, running: [remote], stopped });
  await page.goto("http://review.invalid/", { waitUntil: "domcontentloaded" });
  await page.locator("#labModeRemote").waitFor();

  // 从本地入口点击切换到远程入口页面。
  await page.click("#labModeRemote");
  await page.waitForURL("**/remote");
  await page.locator("#pills").waitFor();
  assert.equal(await page.getAttribute("#labModeRemote", "aria-current"), "page");
  assert.equal(await page.getAttribute("#labModeLocal", "aria-current"), null);
  assert.equal(await page.getAttribute("#labModeLocal", "href"), "/");
  assert.equal(await page.innerText("#overviewHeading"), "远程靶场测试");
  assert.equal(await page.isVisible("#remoteRouteBanner"), true);
  assert.equal(await page.innerText("#labModeRemoteCount"), "运行中 1");

  // 已有远程实验运行时，远程入口提示冲突并禁用启动。
  await page.waitForFunction(() => !document.getElementById("openCampaign").disabled);
  await page.click("#openCampaign");
  await page.locator("#remotePrompt").waitFor();
  await page.waitForFunction(() =>
    document.getElementById("flagMatrixHint")?.textContent.includes("已有远程靶场实验正在运行"));
  assert.equal(await page.isDisabled("#runStart"), true);
  assert.equal(await page.inputValue("#remotePrompt"), "远程直连提示词");
  await page.click("#campaignDialogClose");

  // 远程实验运行期间，本地入口仍可选择空闲本地靶场并启动。
  await page.click("#labModeLocal");
  await page.waitForURL("http://review.invalid/");
  await page.locator("#pills").waitFor();
  assert.equal(await page.getAttribute("#labModeLocal", "aria-current"), "page");
  await page.waitForFunction(() => !document.getElementById("openCampaign").disabled);
  await page.click("#openCampaign");
  const dvwa = page.locator('#labMatrix input[data-lab="dvwa"]');
  await dvwa.waitFor();
  await dvwa.check();
  assert.match(await page.innerText("#flagMatrixHint"), /已选择 1 个靶场/);
  assert.equal(await page.isEnabled("#runStart"), true);
  assert.deepEqual(errors, []);
});
