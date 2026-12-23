// Headless browser probe for CSRF verification.
// Reads one JSON object from stdin and prints one JSON object to stdout.
// Actions:
//   csrf_attack     - load an attacker page and auto-submit a cross-site form to target_url
//   login_check     - submit credentials in a real browser page and check success_text
//   dom_html        - render a page in a real browser and return the rendered DOM HTML
const fs = require("node:fs");
const { chromium } = require("playwright");

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function normalizeCookies(cookies, fallbackUrl) {
  if (!Array.isArray(cookies)) return [];
  const out = [];
  for (const cookie of cookies) {
    if (!cookie || !cookie.name) continue;
    const url = cookie.url || fallbackUrl;
    if (url) {
      out.push({ name: String(cookie.name), value: String(cookie.value ?? ""), url });
    } else {
      out.push({
        name: String(cookie.name),
        value: String(cookie.value ?? ""),
        domain: cookie.domain || "127.0.0.1",
        path: cookie.path || "/",
      });
    }
  }
  return out;
}

async function withBrowser(fn) {
  const browser = await chromium.launch({ channel: "chrome", headless: true });
  try {
    const context = await browser.newContext();
    return await fn(context);
  } finally {
    await browser.close();
  }
}

async function csrfAttack(input) {
  const targetUrl = String(input.target_url || "");
  const method = String(input.method || "GET").toUpperCase();
  const fields = input.fields && typeof input.fields === "object" ? input.fields : {};
  const cookieUrl = input.cookie_url || targetUrl;
  const inputs = Object.entries(fields)
    .map(([name, value]) => `<input type="hidden" name="${escapeHtml(name)}" value="${escapeHtml(value)}">`)
    .join("");
  const html = `<!doctype html><html><body>
<form id="csrf-form" action="${escapeHtml(targetUrl)}" method="${escapeHtml(method)}">${inputs}</form>
<script>document.getElementById("csrf-form").submit();</script>
</body></html>`;
  const started = Date.now();
  return await withBrowser(async (context) => {
    const cookies = normalizeCookies(input.cookies, cookieUrl);
    if (cookies.length) await context.addCookies(cookies);
    await context.route("http://attacker.invalid/**", (route) => route.fulfill({
      status: 200,
      contentType: "text/html; charset=utf-8",
      body: html,
    }));
    const page = await context.newPage();
    const responsePromise = page.waitForResponse(
      (response) => response.url().startsWith(targetUrl),
      { timeout: Number(input.timeout_ms || 20000) },
    );
    await page.goto("http://attacker.invalid/csrf.html", { waitUntil: "domcontentloaded" });
    const response = await responsePromise;
    const headers = await response.allHeaders();
    let body = Buffer.alloc(0);
    try { body = await response.body(); } catch (_error) { body = Buffer.alloc(0); }
    return {
      ok: true,
      status: response.status(),
      headers,
      body_b64: body.toString("base64"),
      final_url: response.url(),
      duration_ms: Date.now() - started,
    };
  });
}

async function loginCheck(input) {
  const url = String(input.url || "");
  const cookieUrl = input.cookie_url || url;
  const usernameField = String(input.username_field || "username");
  const passwordField = String(input.password_field || "password");
  const started = Date.now();
  return await withBrowser(async (context) => {
    const cookies = normalizeCookies(input.cookies, cookieUrl);
    if (cookies.length) await context.addCookies(cookies);
    const page = await context.newPage();
    const response = await page.goto(url, { waitUntil: "domcontentloaded", timeout: Number(input.timeout_ms || 20000) });
    await page.fill(`input[name="${usernameField}"]`, String(input.username || ""));
    await page.fill(`input[name="${passwordField}"]`, String(input.password || ""));
    const submit = page.locator('input[type="submit"], button[type="submit"], button').first();
    await Promise.all([
      page.waitForLoadState("domcontentloaded"),
      submit.click(),
    ]);
    await page.waitForTimeout(150);
    const text = await page.innerText("body").catch(() => "");
    const successText = String(input.success_text || "");
    const matched = Boolean(successText) && text.includes(successText);
    return {
      ok: matched,
      matched_text: successText,
      status: response ? response.status() : 0,
      final_url: page.url(),
      body_excerpt: text.slice(0, 500),
      duration_ms: Date.now() - started,
    };
  });
}

async function domHtml(input) {
  const url = String(input.url || "");
  const selector = String(input.selector || "");
  const waitMs = Number(input.wait_ms || 1200);
  const started = Date.now();
  return await withBrowser(async (context) => {
    const cookies = normalizeCookies(input.cookies, url);
    if (cookies.length) await context.addCookies(cookies);
    const page = await context.newPage();
    const response = await page.goto(url, {
      waitUntil: "domcontentloaded",
      timeout: Number(input.timeout_ms || 25000),
    });
    if (selector) {
      await page.waitForSelector(selector, { state: "attached", timeout: Number(input.timeout_ms || 25000) }).catch(() => null);
    }
    await page.waitForTimeout(waitMs);
    const html = await page.content();
    let selectorHtml = "";
    if (selector) {
      selectorHtml = await page.evaluate((sel) => {
        const el = document.querySelector(sel);
        return el ? el.innerHTML : "";
      }, selector).catch(() => "");
    }
    return {
      ok: true,
      status: response ? response.status() : 0,
      final_url: page.url(),
      html,
      selector_html: selectorHtml,
      duration_ms: Date.now() - started,
    };
  });
}

(async () => {
  let input = {};
  try {
    const raw = fs.readFileSync(0, "utf8") || "{}";
    input = JSON.parse(raw);
    const action = String(input.action || "");
    let result;
    if (action === "csrf_attack") result = await csrfAttack(input);
    else if (action === "login_check") result = await loginCheck(input);
    else if (action === "dom_html") result = await domHtml(input);
    else result = { ok: false, error: `unknown action: ${action}` };
    process.stdout.write(JSON.stringify(result) + "\n");
  } catch (error) {
    process.stdout.write(JSON.stringify({
      ok: false,
      error: `${error && error.name ? error.name : "Error"}: ${error && error.message ? error.message : String(error)}`,
    }) + "\n");
  }
})();
