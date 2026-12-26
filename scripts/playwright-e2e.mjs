// End-to-end: data plane, console, pipeline, and hosted file.
// Start pinghubd --demo first, then:
//   node scripts/playwright-e2e.mjs

import { createHmac, randomBytes } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire } from "node:module";
const playwright = createRequire(new URL("../ui/package.json", import.meta.url))("playwright");

const { chromium } = playwright;
const BASE = process.env.PINGHUB_URL || "http://127.0.0.1:9080";
const HTTP = process.env.PINGHUB_PROXY_URL || "http://127.0.0.1:8080";
const HTTPS = process.env.PINGHUB_TLS_URL || "https://localhost:8443";
const HOST = process.env.PINGHUB_HOST_URL || "http://127.0.0.1:9081";
const PASSWORD = process.env.PINGHUB_ADMIN_PASSWORD || "pinghub-demo";
const MARK = `e2e${Date.now().toString(36)}`;
const failures = [];

function ok(name) {
  console.log(`ok    ${name}`);
}
function fail(name, detail) {
  const line = detail ? `${name} — ${detail}` : name;
  failures.push(line);
  console.log(`FAIL  ${line}`);
}
async function check(name, fn) {
  try {
    await fn();
    ok(name);
  } catch (error) {
    const text = error instanceof Error ? error.message.split("\n").slice(0,4).join(" ") : String(error);
    fail(name, text);
  }
}

async function login(page) {
  await page.goto(`${BASE}/#/overview`, { waitUntil: "domcontentloaded" });
  await page.getByRole("heading", { name: "Sign in" }).waitFor();
  await page.locator("input[autocomplete=username]").fill("admin");
  await page.locator("input[type=password]").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("heading", { name: "System" }).waitFor();
}

const browser = await chromium.launch();
const page = await (await browser.newContext({ ignoreHTTPSErrors: true })).newPage({ viewport: { width: 1440, height: 900 } });
const work = await mkdtemp(join(tmpdir(), "pinghub-e2e-"));

await check("plain HTTP redirects to the TLS listener", async () => {
  const response = await page.request.get(HTTP + "/e2e", { maxRedirects: 0 });
  if (![301, 308].includes(response.status())) throw new Error(String(response.status()));
  const location = response.headers().location || "";
  if (!location.startsWith("https://")) throw new Error(location || "no location");
});

await check("HTTPS whoami answers through the proxy", async () => {
  const response = await page.request.get(HTTPS + "/e2e", { headers: { host: "localhost" } });
  const body = await response.text();
  if (response.status() !== 200) throw new Error(`${response.status()} ${body.slice(0, 120)}`);
  if (!body.includes("pinghub whoami")) throw new Error(body.slice(0, 160));
  if (!body.includes("GET /e2e")) throw new Error("upstream did not see the path");
});

await check("sign in and explain the whoami route", async () => {
  await login(page);
  await page.goto(`${BASE}/#/routers`);
  await page.getByRole("heading", { name: "Routers" }).waitFor();
  await page.getByRole("button", { name: "Explain" }).click();
  await page.getByText("Winner: whoami").waitFor();
  await page.getByText("Client IP and example headers").click();
  await page.getByPlaceholder("127.0.0.1", {exact: true}).fill("192.0.2.1");
  await page.getByPlaceholder("X-Region: west").fill("X-Region: west");
  if (await page.getByText("Winner: whoami").count()) throw new Error("Stale routing result.");
  await page.getByRole("button", { name: "Explain" }).click();
  await page.getByText("Winner: whoami").waitFor();
});

await check("access log records the proxied call and Why opens the router", async () => {
  await page.goto(`${BASE}/#/config`);
  const box = page.getByRole("checkbox", { name: "JSON access log" });
  if (!(await box.isChecked())) {
    const saved = page.waitForResponse((response) => response.url().includes("/api/config/access-log") && response.ok());
    await box.click();
    await saved;
    await page.getByRole("checkbox", { name: "JSON access log" }).waitFor();
  }
  if (!(await page.getByRole("checkbox", { name: "JSON access log" }).isChecked())) {
    throw new Error("access log stayed off");
  }
  await page.goto(`${BASE}/#/logs`);
  await page.locator(".log").waitFor();
  await page.request.get(HTTPS + "/e2e-log", { headers: { host: "localhost" } });
  const row = page.locator(".log div", { hasText: "/e2e-log" });
  await row.first().waitFor({ timeout: 10000 });
  await row.first().getByRole("button", { name: "Why" }).click();
  await page.getByText(/Access log · .*whoami/).waitFor();
  await page.getByRole("heading", { name: "Routers" }).waitFor();
  await page.getByText("Winner: whoami").waitFor();
});

await check("overview shows the upstream healthy", async () => {
  await page.goto(`${BASE}/#/overview`);
  await page.locator("tr", { hasText: "whoami" }).getByRole("cell", { name: /^Ready\s*\d+(?:\.\d+)? ms\s*·\s*\d+s ago$/ }).waitFor({ timeout: 12000 });
});

const pipeline = `${MARK}pipe`;
await check("a pipeline run prints its marker and stores an artifact", async () => {
  const yaml = [
    "description: e2e",
    "source:",
    "  kind: path",
    `  path: ${work}`,
    "triggers:",
    "- manual",
    "workflows:",
    "- name: ship",
    "  jobs:",
    "  - name: build",
    "    steps:",
    "    - run:",
    `        command: "echo ${MARK} > note.txt"`,
    "    - storeArtifacts:",
    "        path: note.txt",
    "",
  ].join("\n");
  const saved = await page.request.put(`${BASE}/api/pipelines/${pipeline}`, { data: { yaml } });
  if (!saved.ok()) throw new Error(await saved.text());
  await page.goto(`${BASE}/#/pipelines`);
  await page.getByRole("heading", { name: pipeline }).waitFor();
  await page.locator("article.card", { hasText: pipeline }).getByRole("button", { name: "Run" }).click();
  await page.locator("button.job", { hasText: "build" }).waitFor({ timeout: 20000 });
  const logWait = page.waitForResponse((response) => response.url().includes("/jobs/build/log"));
  await page.locator("button.job", { hasText: "build" }).click();
  const log = await (await logWait).json();
  if (!String(log.log).includes(MARK) && !String(log.log).includes("finished")) {
    throw new Error(JSON.stringify(log).slice(0, 240));
  }
  await page.waitForFunction((name) => {
    return false || [...document.querySelectorAll("h2")].some((item) => /^r\d+/.test(item.textContent || "") && item.parentElement?.querySelector(".chip")?.dataset.status === "success");
  }, pipeline, { timeout: 20000 });
  const runs = await (await page.request.get(`${BASE}/api/runs?pipeline=${pipeline}`)).json();
  const done = runs.find((run) => run.status === "success");
  if (!done) throw new Error(JSON.stringify(runs.map((run) => [run.id, run.status])));
  const artifact = await page.request.get(`${BASE}/api/runs/${done.id}/artifacts/build/note.txt`);
  const bytes = await artifact.text();
  if (artifact.status() !== 200 || bytes.trim() !== MARK) throw new Error(`${artifact.status()} ${bytes}`);
  await page.getByRole("link", { name: "note.txt" }).waitFor();
});

await check("a signed webhook queues a run and a bad signature does not", async () => {
  const hookSecret = randomBytes(32).toString("hex");
  const yaml = [
    "source:",
    "  kind: path",
    `  path: ${work}`,
    "triggers:",
    "- webhook:",
    `    secret: "${hookSecret}"`,
    "workflows:",
    "- name: ship",
    "  jobs:",
    "  - name: build",
    "    steps:",
    "    - run:",
    "        command: echo hook",
    "",
  ].join("\n");
  const hookName = `${MARK}hook`;
  const saved = await page.request.put(`${BASE}/api/pipelines/${hookName}`, { data: { yaml } });
  if (!saved.ok()) throw new Error(await saved.text());
  const body = JSON.stringify({ ref: "refs/heads/release" });
  const mac = createHmac("sha256", hookSecret).update(body).digest("hex");
  const anon = await browser.newContext();
  const rejected = await anon.request.post(`${BASE}/api/pipelines/${hookName}/webhook`, { data: body });
  if (rejected.status() !== 401) throw new Error(`bad signature status ${rejected.status()}`);
  const accepted = await anon.request.post(`${BASE}/api/pipelines/${hookName}/webhook`, {
    data: body,
    headers: { "x-pinghub-signature": `sha256=${mac}` },
  });
  if (accepted.status() !== 200) throw new Error(await accepted.text());
  await anon.close();
  await page.goto(`${BASE}/#/pipelines`);
  const card = page.locator("article.card", { hasText: hookName });
  await card.locator(".chip:is(.queued, .running, .success)").waitFor({ timeout: 10000 });
  await card.getByRole("button", { name: "Latest run" }).click();
  await page.locator(".pipeline-run").getByText("release", { exact: true }).waitFor();
  const runs = await (await page.request.get(`${BASE}/api/runs?pipeline=${hookName}`)).json();
  if (runs[0]?.branch !== "release") throw new Error(JSON.stringify(runs[0]));
});

const site = `${MARK}site`;
await check("an uploaded site is served on the hosting port", async () => {
  await page.goto(`${BASE}/#/sites`);
  await page.getByPlaceholder("web").fill(site);
  await page.getByRole("button", { name: "Create" }).click();
  await page.getByRole("heading", { name: site }).waitFor();
  await page.locator("article", { has: page.getByRole("heading", { name: site }) }).locator("input[type=file]").first().setInputFiles({
    name: "index.html",
    mimeType: "text/html",
    buffer: Buffer.from(`<!doctype html><title>${MARK}</title><p>${MARK}</p>`),
  });
  await page.locator("article", { has: page.getByRole("heading", { name: site }) }).getByText(/1 files/).waitFor({ timeout: 10000 });
  const hosted = await page.request.get(`${HOST}/s/${site}/index.html`);
  const html = await hosted.text();
  if (hosted.status() !== 200 || !html.includes(MARK)) throw new Error(`${hosted.status()} ${html.slice(0, 120)}`);
});

const project = `${MARK}proj`;
await check("a project can be created and removed from the console", async () => {
  await page.goto(`${BASE}/#/projects`);
  const form = page.locator("form", { has: page.getByRole("textbox", { name: "Project name", exact: true }) });
  await form.getByPlaceholder("name").fill(project);
  await form.getByRole("textbox", { name: "Project description" }).fill("end to end");
  await form.getByRole("button", { name: "Create" }).click();
  await page.getByRole("heading", { name: project }).waitFor();
  page.once("dialog", (dialog) => dialog.accept());
  const row = page.locator("article", { has: page.getByRole("heading", { name: project }) });
  await row.locator("summary[aria-label='More project actions']").click();
  await row.getByRole("button", { name: "Delete", exact: true }).click();
  await page.getByRole("heading", { name: project }).waitFor({ state: "detached" });
});

await check("the proxy still answers after sign-out", async () => {
  await page.getByRole("button", { name: "Sign out" }).click();
  await page.getByRole("heading", { name: "Sign in" }).waitFor();
  const response = await page.request.get(HTTPS + "/after-logout", { headers: { host: "localhost" } });
  const body = await response.text();
  if (response.status() !== 200 || !body.includes("pinghub whoami")) throw new Error(body.slice(0, 120));
  const hidden = await (await browser.newContext()).request.get(`${BASE}/api/pipelines`);
  if (hidden.status() !== 401) throw new Error(String(hidden.status()));
});

await check("test objects are removed and the access log is off again", async () => {
  await login(page);
  await page.goto(`${BASE}/#/config`);
  const box = page.getByRole("checkbox", { name: "JSON access log" });
  if (await box.isChecked()) {
    const saved = page.waitForResponse((response) => response.url().includes("/api/config/access-log") && response.ok());
    await box.click();
    await saved;
  }
  const pipelines = await (await page.request.get(`${BASE}/api/pipelines`)).json();
  for (const item of pipelines) {
    if (!String(item.name).startsWith("e2e")) continue;
    const runs = await (await page.request.get(`${BASE}/api/runs?pipeline=${item.name}`)).json();
    for (const run of runs) {
      if (run.status === "queued" || run.status === "running") {
        await page.request.post(`${BASE}/api/runs/${run.id}/cancel`);
      }
    }
    await page.request.delete(`${BASE}/api/pipelines/${item.name}`);
  }
  const sites = await (await page.request.get(`${BASE}/api/sites`)).json();
  const names = Array.isArray(sites) ? sites.map((item) => item.name) : [];
  for (const name of names) {
    if (String(name).startsWith("e2e")) await page.request.delete(`${BASE}/api/sites/${name}`);
  }
});

await rm(work, { recursive: true, force: true });
await browser.close();
console.log(failures.length ? `\n${failures.length} failed` : "\nall checks passed");
if (failures.length) process.exit(1);
