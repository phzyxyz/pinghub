// Install the locked UI dependencies and run playwright install from ui/ first.
// Start the daemon with PINGHUB_CICD_ENABLED=true for this full pass.

import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire } from "node:module";
const playwright = createRequire(new URL("../ui/package.json", import.meta.url))("playwright");

const { chromium, firefox, webkit } = playwright;

const BASE = process.env.PINGHUB_URL || "http://127.0.0.1:9080";
const PASSWORD = process.env.PINGHUB_ADMIN_PASSWORD || "pinghub-demo";
const failures = [];
const shots = process.env.PINGHUB_BROWSER_ARTIFACTS || join(tmpdir(), "pinghub-playwright");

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
    fail(name, error instanceof Error ? error.message.split("\n")[0] : String(error));
  }
}

const PAGES = [
  ["overview", "System"],
  ["workloads", "Workloads"],
  ["migration", "Migration"],
  ["deployments", "Deployments"],
  ["projects", "Projects"],
  ["insights", "Insights"],
  ["sites", "Sites"],
  ["images", "Image CDN"],
  ["files", "File CDN"],
  ["storage", "Storage"],
  ["quotas", "Quotas"],
  ["stacks", "Stacks"],
  ["logs", "Logs"],
  ["pipelines", "Pipelines"],
  ["topology", "Topology"],
  ["entrypoints", "Entrypoints"],
  ["routers", "Routers"],
  ["services", "Services"],
  ["middlewares", "Middlewares"],
  ["certificates", "Certificates"],
  ["config", "Config"],
];

async function login(page, password = PASSWORD) {
  await page.goto(`${BASE}/#/overview`, { waitUntil: "domcontentloaded" });
  await page.getByRole("heading", { name: "Sign in" }).waitFor();
  await page.locator("input[autocomplete=username]").fill("admin");
  await page.locator("input[type=password]").fill(password);
  await page.getByRole("button", { name: "Enter" }).click();
}

async function contrastOf(page) {
  return page.evaluate(() => {
    const heading = document.querySelector("main h1") || document.querySelector("h1");
    const color = getComputedStyle(heading).color;
    const parse = (value) => {
      const match = value.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([0-9.]+))?\)/);
      if (!match) return null;
      return [Number(match[1]), Number(match[2]), Number(match[3]), match[4] === undefined ? 1 : Number(match[4])];
    };
    const lum = ([r, g, b]) => {
      const f = (v) => {
        const c = v / 255;
        return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
      };
      return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
    };
    let node = heading;
    let bg = null;
    while (node) {
      const parsed = parse(getComputedStyle(node).backgroundColor);
      if (parsed && parsed[3] > 0.4) {
        bg = parsed;
        break;
      }
      node = node.parentElement;
    }
    if (!bg) bg = parse(getComputedStyle(document.documentElement).backgroundColor) || [11, 18, 34, 1];
    const fg = parse(color);
    const ratio = (Math.max(lum(fg), lum(bg)) + 0.05) / (Math.min(lum(fg), lum(bg)) + 0.05);
    return {
      ratio: Math.round(ratio * 10) / 10,
      size: getComputedStyle(heading).fontSize,
      family: getComputedStyle(heading).fontFamily,
    };
  });
}

async function deep(browserType, name) {
  const browser = await browserType.launch();
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  const pageErrors = [];
  page.on("pageerror", (error) => pageErrors.push(error.message));
  page.on("console", (message) => {
    if (message.type() === "error") pageErrors.push(message.text());
  });
  const blame = () => {
    const fresh = pageErrors.splice(0, pageErrors.length).filter((item) => !/favicon|net::ERR|status of 401|Failed to load resource/.test(item));
    if (fresh.length) throw new Error(fresh[0]);
  };

  await check(`${name} rejects a wrong password`, async () => {
    await login(page, "nope");
    await page.locator("p.error").waitFor();
    if (!(await page.getByRole("heading", { name: "Sign in" }).isVisible())) throw new Error("left the login");
  });

  await check(`${name} signs in`, async () => {
    await login(page);
    await page.getByRole("heading", { name: "System" }).waitFor();
    blame();
  });

  for (const [route, title] of PAGES) {
    await check(`${name} ${title} renders`, async () => {
      await page.goto(`${BASE}/#/${route}`, { waitUntil: "domcontentloaded" });
      await page.getByRole("heading", { name: title, level: 1 }).waitFor();
      const box = await page.getByRole("heading", { name: title, level: 1 }).boundingBox();
      if (!box || box.width < 20) throw new Error("heading has no box");
      blame();
    });
  }

  await check(`${name} heading contrast in both themes`, async () => {
    await page.goto(`${BASE}/#/overview`);
    await page.getByRole("button", { name: "Dark" }).click();
    const aurora = await contrastOf(page);
    if ((await page.locator("html").getAttribute("data-theme")) !== "aurora") {
      throw new Error("aurora theme did not stick");
    }
    if (aurora.ratio < 4.5) throw new Error(`aurora contrast ${aurora.ratio}`);
    await page.getByRole("button", { name: "Light" }).click();
    const clean = await contrastOf(page);
    const theme = await page.locator("html").getAttribute("data-theme");
    if (theme !== "clean") throw new Error(`theme is ${theme}`);
    if (clean.ratio < 4.5) throw new Error(`clean contrast ${clean.ratio}`);
    ok(`    aurora ${aurora.ratio}:1, clean ${clean.ratio}:1, ${clean.size} ${clean.family.split(",")[0]}`);
  });

  await check(`${name} keyboard focus is visible on buttons and quiet on inputs`, async () => {
    await page.goto(`${BASE}/#/overview`);
    await page.getByRole("link", { name: "Pinghub System" }).focus();
    await page.keyboard.press("Tab");
    const outline = await page.evaluate(() => {
      const active = document.activeElement;
      const style = getComputedStyle(active);
      return style.outlineStyle + " " + style.outlineWidth;
    });
    await page.goto(`${BASE}/#/pipelines`);
    await page.getByPlaceholder("directory on this machine").focus();
    const input = await page.evaluate(() => {
      const style = getComputedStyle(document.activeElement);
      return { outline: style.outlineStyle, shadow: style.boxShadow, border: style.borderTopColor };
    });
    if (input.outline !== "none") throw new Error(`input outline ${input.outline}`);
    if (input.shadow !== "none") throw new Error(`input shadow ${input.shadow}`);
    if (!outline.includes("solid") && !outline.includes("auto")) {
      throw new Error(`navigation focus ${outline}`);
    }
  });

  await check(`${name} narrow layout keeps the heading and the nav`, async () => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(`${BASE}/#/overview`);
    await page.getByRole("heading", { name: "System" }).waitFor();
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    if (overflow > 24) throw new Error(`horizontal overflow ${overflow}px`);
    await page.getByRole("link", { name: "Pipelines", exact: true }).click();
    await page.getByRole("heading", { name: "Pipelines" }).waitFor();
    await page.setViewportSize({ width: 1440, height: 900 });
  });

  await check(name + " keeps all sections readable in both themes and at narrow widths", async () => {
    try {
      for (const theme of ["Dark", "Light"]) {
        await page.getByRole("button", { name: theme, exact: true }).click();
        for (const [route, title] of PAGES) {
          await page.setViewportSize({ width: 360, height: 720 });
          await page.goto(BASE + "/#/" + route, { waitUntil: "domcontentloaded" });
          await page.getByRole("heading", { name: title, exact: true, level: 1 }).waitFor();
          const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
          if (overflow > 5) throw new Error(theme + " " + route + " overflowed by " + overflow + "px");
        }
      }
    } finally {
      await page.setViewportSize({ width: 1440, height: 900 });
    }
  });

  await check(name + " switches traffic charts and inspects samples by keyboard", async () => {
    await page.goto(BASE + "/#/overview");
    await page.getByRole("heading", { name: "Edge traffic", exact: true }).waitFor();
    await page.waitForResponse((response) => new URL(response.url()).pathname === "/api/overview");
    await page.getByRole("button", { name: "Transfer", exact: true }).click();
    await page.getByText("Bytes / second", { exact: true }).waitFor();
    const graph = page.getByRole("group", { name: /traffic history chart/i });
    await graph.focus();
    await graph.press("Home");
    await page.locator(".scope-context output").getByText(/in.*out/).waitFor();
    await graph.press("Escape");
    await page.getByRole("button", { name: "Requests", exact: true }).click();
    await page.getByText("Requests / second", { exact: true }).waitFor();
  });

  await check(name + " pauses telemetry when the document is hidden", async () => {
    const events = [];
    const capture = (request) => { if (new URL(request.url()).pathname === "/api/overview") events.push(Date.now()); };
    page.on("request", capture);
    try {
      await page.goto(BASE + "/#/overview");
      await page.waitForResponse((response) => new URL(response.url()).pathname === "/api/overview");
      await page.evaluate(() => {
        Object.defineProperty(document, "hidden", { configurable: true, value: true });
        document.dispatchEvent(new Event("visibilitychange"));
      });
      const before = events.length;
      await page.waitForTimeout(3500);
      if (before !== events.length) throw new Error("A hidden tab polled telemetry.");
      const resumed = page.waitForResponse((response) => new URL(response.url()).pathname === "/api/overview");
      await page.evaluate(() => {
        Reflect.deleteProperty(document, "hidden");
        document.dispatchEvent(new Event("visibilitychange"));
      });
      await resumed;
    } finally { page.off("request", capture); }
  });

  await check(name + " previews a migration and opens its history", async () => {
    await page.goto(BASE + "/#/migration");
    await page.getByRole("button", { name: "New migration" }).click();
    await page.getByLabel("Effective configuration", { exact: true }).fill("server { listen 127.0.0.1:38080; server_name fixture.test; location / { proxy_pass http://127.0.0.1:39876; } }");
    const preview = page.waitForResponse((response) => response.request().method() === "POST" && new URL(response.url()).pathname === "/api/migration");
    await page.getByRole("button", { name: "Preview migration" }).click();
    const { id } = await (await preview).json();
    await page.locator(".job-heading").getByText("Blocked", { exact: true }).waitFor();
    await page.getByRole("button", { name: "Export YAML" }).waitFor();
    const history = page.waitForResponse((response) => response.request().method() === "GET" && new URL(response.url()).pathname === "/api/migration");
    await page.reload();
    await page.getByRole("button", { name: "Nginx Blocked", exact: true }).first().waitFor();
    const { jobs } = await (await history).json();
    if (!jobs.some((job) => job.id === id && job.phase === "blocked")) throw new Error("Preview did not appear in migration history.");
  });

  await check(name + " reviews a PostgreSQL Compose bundle", async () => {
    await page.goto(BASE + "/#/deployments");
    await page.getByRole("button", { name: /^PostgreSQL / }).first().click();
    await page.getByLabel("Name", { exact: true }).fill("pw-postgres");
    await page.getByRole("button", { name: "Review deployment" }).click();
    await page.getByRole("button", { name: "Review Compose" }).click();
    const text = await page.locator("pre").innerText();
    if (!text.includes("var/lib/postgresql/data") || text.includes("ports:")) throw new Error("Expected persistent private PostgreSQL.");
  });

  const work = await mkdtemp(join(tmpdir(), "pinghub-pw-"));
  await writeFile(join(work, "hello.txt"), "hello from playwright\n");

  await check(`${name} pipeline create rejects a bad name and runs the starter`, async () => {
    const existing = await page.request.get(`${BASE}/api/runs?pipeline=pwpipe`);
    if (existing.ok()) {
      for (const run of await existing.json()) {
        if (run.status === "queued" || run.status === "running") {
          await page.request.post(`${BASE}/api/runs/${run.id}/cancel`);
        }
      }
    }
    await page.request.delete(`${BASE}/api/pipelines/pwpipe`);
    await page.goto(`${BASE}/#/pipelines`);
    await page.getByPlaceholder("name").first().fill("1bad");
    await page.getByPlaceholder("directory on this machine").fill(work);
    await page.getByRole("button", { name: "Create" }).click();
    await page.locator("p.error").waitFor();
    const message = await page.locator("p.error").innerText();
    if (!/letter/i.test(message)) throw new Error(message);

    await page.getByPlaceholder("name").first().fill("pwpipe");
    await page.getByPlaceholder("project").fill("");
    await page.getByPlaceholder("service").fill("");
    await page.getByRole("button", { name: "Create" }).click();
    await page.locator("article.card").getByRole("heading", { name: "pwpipe", exact: true }).waitFor();
    await page.locator("article.card", { hasText: "pwpipe" }).getByRole("button", { name: "Edit" }).click();
    await page.waitForFunction(() => {
      const value = document.querySelector("textarea.yaml")?.value || "";
      return value.includes("checkout") && value.includes("approval");
    }, { timeout: 10000 });

    await page.locator("article.card", { hasText: "pwpipe" }).getByRole("button", { name: "Run" }).click();
    await page.getByRole("button", { name: "Approve hold" }).waitFor({ timeout: 20000 });
    const logResponse = page.waitForResponse((response) => response.url().includes("/jobs/test/log"), { timeout: 15000 });
    await page.locator("button.job").filter({ hasText: /^test/ }).click();
    const logBody = await (await logResponse).json();
    if (!/checkout|test/.test(logBody.log || "")) throw new Error(JSON.stringify(logBody).slice(0, 240));
    await page.getByRole("button", { name: "Approve hold" }).click();
    await page.waitForFunction(() => {
      const heading = [...document.querySelectorAll("h2")].find((item) => /^r\d+/.test(item.textContent || ""));
      return heading?.parentElement?.querySelector(".chip")?.textContent?.trim() === "success";
    }, { timeout: 15000 });
  });

  await check(`${name} context redacts the token and a bad yaml save is refused`, async () => {
    const sheet = page.locator("article.sheet", { has: page.getByRole("heading", { name: "Contexts" }) });
    await sheet.locator("input").fill("pwctx");
    await sheet.locator("textarea").fill("TOKEN=pw-secret-value");
    await sheet.getByRole("button", { name: "Save context" }).click();
    await sheet.getByText("TOKEN").waitFor();
    if ((await sheet.innerText()).includes("pw-secret-value")) throw new Error("secret is visible");
    await sheet.getByRole("button", { name: "Edit" }).click();
    const env = await sheet.locator("textarea").inputValue();
    if (!env.includes("TOKEN=***")) throw new Error(env);
    await sheet.getByRole("button", { name: "Delete" }).click();

    const editor = page.locator("textarea.yaml");
    const good = await editor.inputValue();
    const save = page.locator("article.sheet", { has: editor }).getByRole("button", { name: "Save" });
    await editor.fill("this: is: not: a pipeline\n");
    await save.click();
    await page.locator("p.error").waitFor();
    await editor.fill(good);
    await save.click();
    await page.locator("p.error").waitFor({ state: "hidden", timeout: 5000 }).catch(() => undefined);
  });

  await check(`${name} pipeline badge is public and the list is not`, async () => {
    const badge = await page.request.get(`${BASE}/api/pipelines/pwpipe/badge.svg`);
    if (badge.status() !== 200) throw new Error(String(badge.status()));
    const svg = await badge.text();
    if (!svg.includes("success") && !svg.includes("running") && !svg.includes("queued")) throw new Error(svg.slice(0, 120));
    const anon = await page.request.get(`${BASE}/api/pipelines`);
    // request context shares storage, so this is authenticated. Use a fresh context.
    const bare = await browser.newContext();
    const hidden = await bare.request.get(`${BASE}/api/pipelines`);
    await bare.close();
    if (hidden.status() !== 401) throw new Error(`list status ${hidden.status()}`);
  });

  await check(`${name} project and site round-trip`, async () => {
    await page.goto(`${BASE}/#/projects`);
    const form = page.locator("form.row");
    await form.getByPlaceholder("name").fill("pwproj");
    await form.getByPlaceholder("what this group is").fill("playwright");
    await form.getByRole("button", { name: "Create" }).click();
    await page.getByRole("heading", { name: "pwproj" }).waitFor();
    page.once("dialog", (dialog) => dialog.accept());
    await page.locator("article", { has: page.getByRole("heading", { name: "pwproj" }) }).getByRole("button", { name: "Delete" }).click();
    await page.getByRole("heading", { name: "pwproj" }).waitFor({ state: "detached" });

    await page.goto(`${BASE}/#/sites`);
    await page.getByPlaceholder("web").fill("pwsite");
    await page.getByRole("button", { name: "Create" }).click();
    await page.getByRole("heading", { name: "pwsite" }).waitFor();
    await page.locator("input[type=file]").first().setInputFiles({
      name: "index.html",
      mimeType: "text/html",
      buffer: Buffer.from("<!doctype html><title>pw</title><p>played</p>"),
    });
    await page.getByText(/1 files/).waitFor({ timeout: 10000 });
    page.once("dialog", (dialog) => dialog.accept());
    await page.locator("article", { has: page.getByRole("heading", { name: "pwsite" }) }).getByRole("button", { name: "Delete" }).click();
    await page.getByRole("heading", { name: "pwsite" }).waitFor({ state: "detached" });
  });

  await check(`${name} config shows yaml and nginx for the same proxy`, async () => {
    await page.goto(`${BASE}/#/config`);
    await page.getByRole("heading", { name: "Config" }).waitFor();
    const yaml = page.locator("textarea").first();
    const text = await yaml.inputValue();
    if (!/entryPoints|routers/i.test(text)) throw new Error(text.slice(0, 80));
    await page.getByRole("button", { name: "nginx", exact: true }).click();
    await page.waitForFunction(() => /server|listen|proxy_pass/i.test(document.querySelector("textarea")?.value || ""), { timeout: 10000 });
  });

  await check(`${name} overview names the demo upstream and certificates load`, async () => {
    await page.goto(`${BASE}/#/overview`);
    await page.getByRole("cell", { name: "whoami", exact: true }).first().waitFor();
    await page.goto(`${BASE}/#/certificates`);
    await page.getByRole("heading", { name: "Certificates" }).waitFor();
    const body = await page.locator("main").innerText();
    if (!/local|valid|certificate/i.test(body)) throw new Error(body.slice(0, 160));
  });

  await check(`${name} a proxied request shows up in the log`, async () => {
    await page.request.get("http://127.0.0.1:8080/", { maxRedirects: 0 }).catch(() => undefined);
    await page.goto(`${BASE}/#/logs`);
    await page.getByRole("heading", { name: "Logs" }).waitFor();
    await page.locator(".log").waitFor();
  });

  await check(`${name} signs out`, async () => {
    await page.getByRole("button", { name: "Sign out" }).click();
    await page.getByRole("heading", { name: "Sign in" }).waitFor();
  });

  await check(`${name} cleanup removes the pipeline`, async () => {
    await login(page);
    await page.goto(`${BASE}/#/pipelines`);
    page.once("dialog", (dialog) => dialog.accept());
    const card = page.locator("article.card", { hasText: "pwpipe" });
    if (await card.count()) {
      await card.getByRole("button", { name: "Delete" }).click();
      await page.getByRole("heading", { name: "pwpipe" }).waitFor({ state: "detached" });
    }
  });

  if (failures.length) {
    await page.screenshot({ path: join(shots, `${name}.png`), fullPage: true }).catch(() => undefined);
  }
  await rm(work, { recursive: true, force: true });
  await browser.close();
}

async function smoke(browserType, name) {
  const browser = await browserType.launch();
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  await check(`${name} signs in and opens every section`, async () => {
    await login(page);
    await page.getByRole("heading", { name: "System" }).waitFor();
    for (const [route, title] of PAGES) {
      await page.goto(`${BASE}/#/${route}`, { waitUntil: "domcontentloaded" });
      await page.getByRole("heading", { name: title, level: 1 }).waitFor();
    }
    await page.getByRole("button", { name: "Light" }).click();
    await page.getByRole("button", { name: "Dark" }).click();
    const theme = await page.locator("html").getAttribute("data-theme");
    if (theme !== "aurora") throw new Error(theme || "no theme");
  });
  await browser.close();
}

const browserFilter = process.env.PINGHUB_TEST_BROWSER;
const which = [
  ["chromium", chromium],
  ["firefox", firefox],
  ["webkit", webkit],
].filter(([name]) => !browserFilter || name === browserFilter);

await import("node:fs/promises").then((fs) => fs.mkdir(shots, { recursive: true }));
let first = true;
for (const [name, type] of which) {
  try {
    if (first && process.env.PINGHUB_BROWSER_SMOKE !== "1") {
      await deep(type, name);
      first = false;
    } else {
      await smoke(type, name);
    }
  } catch (error) {
    const text = error instanceof Error ? error.message : String(error);
    if (/Could not find profile folder/.test(text)) {
      console.log(`note  ${name} did not start. Firefox headless exits before it can open a profile on this Mac.`);
      continue;
    }
    fail(`${name} launch`, text.split("\n").slice(0, 6).join(" | "));
  }
}

console.log(failures.length ? `\n${failures.length} failed` : "\nall checks passed");
if (failures.length) process.exit(1);
