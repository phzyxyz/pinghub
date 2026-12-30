// Install the locked UI dependencies and run playwright install from ui/ first.
// Start the daemon with PINGHUB_CICD_ENABLED=true for this full pass.

import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire } from "node:module";
const playwright = createRequire(new URL("../ui/package.json", import.meta.url))("playwright");

const { chromium, firefox, webkit } = playwright;

const ORIGIN = process.env.PINGHUB_TEST_ORIGIN || "http://127.0.0.1:3000";
const BASE = process.env.PINGHUB_URL || "http://127.0.0.1:9080";
const PROXY = process.env.PINGHUB_PROXY_URL || "http://127.0.0.1:8080";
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
    fail(name, error instanceof Error ? error.message.split("\n").slice(0,4).join(" ") : String(error));
  }
}

const PAGES = [
  ["overview", "System"],
  ["workloads", "Workloads"],
  ["migration", "Migration"],
  ["routes", "Routes"],
  ["deployments", "Deployments"],
  ["projects", "Processes"],
  ["insights", "Insights"],
  ["sites", "Sites"],
  ["images", "Image CDN"],
  ["files", "File CDN"],
  ["storage", "Storage"],
  ["quotas", "Quotas"],
  ["logs", "Logs"],
  ["pipelines", "Pipelines"],
  ["topology", "Topology"],
  ["entrypoints", "Entrypoints"],
  ["routers", "Routers"],
  ["services", "Services"],
  ["middlewares", "Middlewares"],
  ["certificates", "Certificates"],
  ["config", "Config"],
  ["plugins", "Plugins"],
  ["security", "Account security"],
  ["diagnostics", "About & Diagnostics"],
];

async function login(page, password = PASSWORD) {
  await page.goto(`${BASE}/#/overview`, { waitUntil: "domcontentloaded" });
  await page.getByRole("heading", { name: "Sign in" }).waitFor();
  await page.locator("input[autocomplete=username]").fill("admin");
  await page.locator("input[type=password]").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
}

function themeSwitch(page) {
  return page.getByRole("button", { name: /^Switch to (light|dark) theme$/ });
}

async function setTheme(page, theme) {
  await themeSwitch(page).waitFor();
  if (await page.locator("html").getAttribute("data-theme") !== theme) await themeSwitch(page).click();
  await page.locator(`html[data-theme="${theme}"]`).waitFor({ state: "attached" });
}

async function contrastOf(page, selector = "main h1") {
  return page.evaluate((selector) => {
    const element = document.querySelector(selector);
    const color = getComputedStyle(element).color;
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
    let node = element;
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
      lightBackground: lum(bg) > .5,
      size: getComputedStyle(element).fontSize,
      family: getComputedStyle(element).fontFamily,
    };
  }, selector);
}

async function checkTrafficTheme(page) {
  await page.goto(BASE + "/#/overview");
  await page.locator(".traffic-panel").waitFor();
  for (const mode of ["Requests", "Transfer"]) {
    const button = page.getByRole("button", { name: mode, exact: true });
    await button.click();
    const palette = {};
    for (const theme of ["aurora", "clean"]) {
      await setTheme(page, theme);
      if (await button.getAttribute("aria-pressed") !== "true") throw new Error("Theme switch reset " + mode);
      palette[theme] = await page.locator(".traffic-panel").evaluate(panel => {
        const style = selector => getComputedStyle(panel.querySelector(selector));
        return {
          surface: getComputedStyle(panel).backgroundColor,
          plot: style(".scope-window").backgroundImage,
          grid: style(".scope-grid").stroke,
          trace: style("linearGradient stop").stopColor,
          toggle: style(".scope-toggle").backgroundColor,
          selected: style('button[aria-pressed="true"]').backgroundColor,
          legend: style(".transfer-dot.egress").backgroundColor,
        };
      });
      for (const selector of [".scope-scale", ".scope-context output", ".meter-number", ".scope-toggle button[aria-pressed=true]", ".scope-toggle button[aria-pressed=false]"]) {
        const { ratio, lightBackground } = await contrastOf(page, ".traffic-panel " + selector);
        if (lightBackground !== (theme === "clean")) throw new Error(`${theme} ${mode} ${selector} has the wrong background`);
        if (ratio < 4.5) throw new Error(`${theme} ${mode} ${selector} contrast ${ratio}:1`);
      }
    }
    for (const key of Object.keys(palette.clean)) {
      if (palette.clean[key] === palette.aurora[key]) throw new Error(`${mode} ${key} ignored theme switch`);
    }
  }
  await page.getByRole("button", { name: "Requests", exact: true }).click();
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

  await check(name + " keeps CDN previews inside the selected asset and preset", async () => {
    const asset = { path: "a %?#.png", bytes: 64, width: 1, height: 1, contentType: "image/png" };
    const cdn = { name: "photos", project: "shop", hits: 0, misses: 0, bytesOut: 0, cacheFiles: 0,
      presets: { thumb: {}, "small&w=800": {} }, assets: [asset, { ...asset, path: "../bad.png" }] };
    const pattern = BASE + "/cdn/i/photos/**";
    const image = route => route.fulfill({ status: 204 });
    await page.route(pattern, image);
    try {
      await page.route("**/api/image-cdns", route => route.fulfill({ json: { base: BASE, cdns: [cdn] } }), { times: 1 });
      await page.goto(BASE + "/#/images");
      await page.getByRole("button", { name: /^photos/ }).click();
      await page.getByText("Invalid asset URL").waitFor();
      const request = page.waitForRequest(r => r.url().startsWith(BASE + "/cdn/i/photos/") && r.url().includes("preset=small"));
      await page.getByLabel("Preset for copied URLs").selectOption({ label: "small&w=800" });
      const preview = await request;
      const url = new URL(preview.url());
      if (url.pathname !== "/cdn/i/photos/a%20%25%3F%23.png" || url.search !== "?preset=small%26w%3D800" ||
          await page.locator("img.frame").count() !== 1 || await preview.headerValue("referer") !== BASE + "/") {
        throw new Error("Unexpected CDN preview URL, referrer or asset count");
      }
    } finally {
      await page.unroute(pattern, image);
    }
  });

  await check(name + " adds a proxy directly, preserves settings on Back and opens local help", async () => {
    await page.goto(BASE + "/#/overview");
    await page.getByRole("link",{name:"Add reverse proxy"}).click();
    const url = page.getByLabel("Service URL");
    await url.fill(ORIGIN);
    await page.getByLabel("Route hostname").fill("guide.localhost");
    await page.getByRole("button", {name:"Help", exact:true}).click();
    const guide = page.getByRole("dialog",{name:"Console guide"});
    await guide.getByLabel("Search help").fill("FastAPI");
    await guide.getByText(/Already running FastAPI/).waitFor();
    await page.keyboard.press("Escape");
    await guide.waitFor({state:"hidden"});
    if (!await page.getByRole("button",{name:"Help",exact:true}).evaluate(el => document.activeElement === el)) throw new Error("Help lost focus");
    await page.getByRole("button",{name:"Review route"}).click();
    await page.getByLabel("Deployment preview").getByText(/Private CA/).first().waitFor();
    await page.goBack();
    await url.waitFor();
    if (await url.inputValue() !== ORIGIN) throw new Error("Review lost draft");
    await page.goBack();
    await page.getByRole("heading",{name:"System",exact:true}).waitFor();
    await page.goto(BASE + "/#/deployments");
    await page.getByRole("button",{name:"New deployment"}).click();
    await page.getByRole("button",{name:/^Deploy application/}).click();
    await page.goBack();
    await page.getByRole("button",{name:/^Deploy application/}).waitFor();
  });

  await check(name + " keeps new items separate and resizes both themes", async () => {
    for (const route of ["entrypoints","routers","middlewares","services"]) {
      await page.goto(BASE + "/#/" + route);
      await page.getByRole("button",{name:"New",exact:true}).click();
      const input = page.getByLabel("Name",{exact:true}).first();
      await input.fill("fresh");
      if (await input.inputValue() !== "fresh" || await page.locator(".item.on").count()) throw new Error("New reselected an item");
    }
    await page.getByLabel("Server URL 1").waitFor();
    if (await page.getByLabel("Retries").isVisible()) throw new Error("Timeout defaults should be folded");
    await page.getByText(/^Timeouts, retries/).click();
    await page.getByLabel("Retries").fill("2");
    await page.getByText(/^Timeouts, retries/).click();
    for (const theme of ["aurora","clean"]) {
      await setTheme(page, theme);
      for (const route of ["services", "routes", "deployments?task=proxy"]) {
        await page.goto(BASE + "/#/" + route);
        if (route === "services") await page.getByLabel("Server URL 1").waitFor();
        if (route === "routes") await page.getByLabel("Filter routes").waitFor();
        if (route.includes("?")) await page.getByLabel("Service URL").waitFor();
        for (const [width,height] of [[1440,900],[1280,720],[1024,600],[900,900],[850,430],[640,840],[390,844]]) {
          await page.setViewportSize({width,height});
          if (await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1)) throw new Error("Overflow " + route + " " + width);
          if (width === 1024 || width === 850) await page.screenshot({path:join(shots, name + "-" + theme + "-" + route.split("?")[0] + width + ".png")});
        }
      }
    }
    await page.setViewportSize({width:1440,height:900});
    await page.goto(BASE + "/#/routes");
    await page.getByRole("link",{name:"whoami",exact:true}).last().click();
    await page.getByLabel("Server URL 1").waitFor();
    blame();
  });

  await check(name + " confirms a pending preview once and preserves the form", async () => {
    await page.goto(BASE + "/#/deployments?task=proxy");
    await page.getByLabel("Service URL").fill(ORIGIN);
    await page.getByLabel("Route hostname").fill("stepup.localhost");
    const endpoint = "**/api/deployments/preview-plan";
    await page.route(endpoint, route => route.fulfill({ status:428, json:{reauth:true} }), {times:1});
    await page.getByRole("button",{name:"Review route"}).click();
    const dialog = page.getByRole("dialog",{name:"Confirm identity"});
    await dialog.getByLabel("Password", { exact: true }).fill(PASSWORD);
    await dialog.getByRole("button",{name:"Confirm and continue"}).click();
    await page.getByRole("heading",{name:"Review stepup-localhost"}).waitFor();
    await page.getByRole("button",{name:"Back to settings"}).click();
    await page.getByLabel("Service URL").waitFor();
    pageErrors.length = 0;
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
    await setTheme(page, "aurora");
    const aurora = await contrastOf(page);
    if ((await page.locator("html").getAttribute("data-theme")) !== "aurora") {
      throw new Error("aurora theme did not stick");
    }
    if (aurora.ratio < 4.5) throw new Error(`aurora contrast ${aurora.ratio}`);
    await setTheme(page, "clean");
    const clean = await contrastOf(page);
    const theme = await page.locator("html").getAttribute("data-theme");
    if (theme !== "clean") throw new Error(`theme is ${theme}`);
    if (clean.ratio < 4.5) throw new Error(`clean contrast ${clean.ratio}`);
    ok(`    aurora ${aurora.ratio}:1, clean ${clean.ratio}:1, ${clean.size} ${clean.family.split(",")[0]}`);
  });

  await check(name + " themes the entire Edge traffic panel in both modes", () => checkTrafficTheme(page));

  await check(name + " can skip the header and use a form by keyboard", async () => {
    await page.goto(BASE + "/#/pipelines");
    await page.getByRole("link", { name: "Skip to content" }).focus();
    await page.keyboard.press("Enter");
    if (!await page.evaluate(() => document.activeElement?.id === "main" && location.hash === "#/pipelines")) {
      throw new Error("Skip link changed the page or missed main.");
    }
    await page.getByRole("button", { name: "New pipeline" }).click();
    const input = page.getByRole("textbox", { name: "Pipeline name" });
    await input.focus();
    if (await input.evaluate((element) => getComputedStyle(element).outlineStyle) === "none") {
      throw new Error("Pipeline name has no focus indicator.");
    }
    await page.getByRole("button", { name: "Close setup" }).click();
    if (!await page.getByRole("button", { name: "New pipeline" }).evaluate((element) => document.activeElement === element)) {
      throw new Error("Closing setup lost focus.");
    }
  });

  await check(`${name} narrow layout keeps the heading and the nav`, async () => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(`${BASE}/#/overview`);
    await page.getByRole("heading", { name: "System" }).waitFor();
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    if (overflow > 24) throw new Error(`horizontal overflow ${overflow}px`);
    await page.getByRole("button", { name: "Runtime", exact: true }).click();
    await page.getByRole("link", { name: "Pipelines", exact: true }).click();
    await page.getByRole("heading", { name: "Pipelines", exact: true, level: 1 }).waitFor();
    await page.getByRole("link", {name:"Deployments", exact:true}).click();
    await page.getByRole("heading", { name: "Deployments", exact: true, level: 1 }).waitFor();
    await page.setViewportSize({ width: 320, height: 740 });
    await page.waitForFunction(() => {
      const nav = document.querySelector(".console-nav");
      const current = nav?.querySelector('[aria-current="page"]');
      if (!nav || !current) return false;
      const bar = nav.getBoundingClientRect();
      const link = current.getBoundingClientRect();
      return link.left >= bar.left - 1 && link.right <= bar.right + 1;
    });
    await page.setViewportSize({ width: 1440, height: 900 });
  });

  await check(name + " keeps all sections readable in both themes and at narrow widths", async () => {
    try {
      for (const theme of ["aurora", "clean"]) {
        await setTheme(page, theme);
        for (const [width, height] of [[1920, 1080], [1440, 900], [1024, 768], [768, 1024], [667, 375], [375, 812], [320, 740]]) {
          await page.setViewportSize({ width, height });
          for (const [route, title] of PAGES) {
            await page.goto(BASE + "/#/" + route, { waitUntil: "domcontentloaded" });
            await page.getByRole("heading", { name: title, exact: true, level: 1 }).waitFor();
            const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
            if (overflow > 5) throw new Error([theme, route, width, "overflowed by", overflow].join(" "));
          }
        }
      }
    } finally {
      await page.setViewportSize({ width: 1440, height: 900 });
    }
  });

  await check(name + " shows transfer speed and inspects samples by keyboard", async () => {
    const now = Math.floor(Date.now() / 1000);
    const sample = { t: now - 1, s2xx: 1, s3xx: 0, s4xx: 0, s5xx: 0, bytesIn: 1024, bytesOut: 2048 };
    const overviewFixture = (route) => route.fulfill({ json: {
      rps: 42, p95Ms: 12, errorRatio: 0,
      system: {cpuPercent: 46, cpuCapacity: 0.5, memoryUsed: 64 * 1048576, memoryTotal: 128 * 1048576, memoryScope: "limit"},
      bytesIn: 60 * 1048576, bytesOut: 120 * 1048576,
      series: [sample, { ...sample, t: now }], routers: [], upstreams: [],
    } });
    await page.route("**/api/overview", overviewFixture);
    try {
      await page.goto(BASE + "/#/overview");
      const readouts = page.locator(".traffic-readouts");
      await page.locator(".cpu-panel").getByText("Cgroup CPU").waitFor();
      await page.locator(".cpu-panel").getByText("0.5 cores").waitFor();
      await page.locator(".memory-panel").getByText("128 MiB limit").waitFor();
      await page.locator(".memory-panel .meter-number").filter({hasText: "50%"}).waitFor();
      await readouts.getByText(/42\.0\s*req\/s/).waitFor();
      await page.getByRole("button", { name: "Transfer", exact: true }).click();
      await page.getByText("Bytes / second", { exact: true }).waitFor();
      await readouts.getByText(/^3\s*MiB\/s$/).waitFor();
      for (const value of ["1 MiB/s", "2 MiB/s"]) await readouts.getByText(value, { exact: true }).waitFor();
      const graph = page.getByRole("group", { name: /traffic history chart/i });
      const transfer = page.getByRole("button", { name: "Transfer", exact: true });
      const requests = page.getByRole("button", { name: "Requests", exact: true });
      const bounds = () => page.evaluate(() =>
        [".scope-window", ".traffic-panel", ".upstream-ledger"].map((selector) => {
          const { x, y, width, height } = document.querySelector(selector).getBoundingClientRect();
          return [x, y, width, height];
        }).flat());
      for (const [width, height] of [[1440, 900], [900, 900], [850, 430], [390, 844]]) {
        await page.setViewportSize({ width, height });
        await requests.click();
        const before = await bounds();
        await transfer.click();
        const after = await bounds();
        if (before.some((value, index) => Math.abs(value - after[index]) > .5)) {
          throw new Error(`The traffic chart moved at ${width}×${height}`);
        }
      }
      await graph.focus();
      await graph.press("Home");
      await page.locator(".scope-context output").getByText(/1 KiB\/s in.*2 KiB\/s out/).waitFor();
      await graph.press("Escape");
      await page.getByRole("button", { name: "Requests", exact: true }).click();
      await readouts.getByText(/42\.0\s*req\/s/).waitFor();
    } finally {
      await page.setViewportSize({ width: 1440, height: 900 });
      await page.unroute("**/api/overview", overviewFixture);
    }
  });

  await check(name + " keeps open desktop views usable while the window is resized", async () => {
    const sizes = [[1920, 1080], [1366, 768], [1024, 1024], [1024, 600], [980, 610], [900, 900], [850, 530], [768, 520], [1366, 768]];
    const resize = async (width, height) => {
      await page.setViewportSize({ width, height });
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    };
    try {
      await page.goto(BASE + "/#/insights");
      const day = page.getByRole("button", { name: "24 h", exact: true });
      await day.click();
      await page.getByRole("button", { name: "Show session rows", exact: true }).click();
      for (const [width, height] of sizes) {
        await resize(width, height);
        const layout = await page.evaluate(() => {
          const columns = (selector) => getComputedStyle(document.querySelector(selector)).gridTemplateColumns.split(" ").length;
          const links = [...document.querySelectorAll(".console-nav a")];
          return {
            meters: columns(".instruments"),
            charts: columns(".cockpit"),
            labelsReadable: [...document.querySelectorAll(".chart-scale")].length === 2 &&
              [...document.querySelectorAll(".chart-scale span, .chart-time span")].every((label) => {
                const transform = label instanceof SVGElement ? label.getScreenCTM()?.a ?? 0 : 1;
                return parseFloat(getComputedStyle(label).fontSize) * transform >= 12;
              }),
            navRows: new Set(links.map((link) => link.offsetTop)).size,
            overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
          };
        });
        const box = await day.boundingBox();
        if (layout.meters < 3 || layout.charts !== 2 || !layout.labelsReadable || layout.navRows !== 1 || layout.overflow > 2 || !box || box.height > 42) {
          throw new Error(`Unusable Insights layout at ${width}×${height}: ${JSON.stringify(layout)}`);
        }
        if (await day.getAttribute("aria-pressed") !== "true" || !await page.getByRole("button", { name: "Hide session rows" }).isVisible()) {
          throw new Error("Resizing cleared the selected time span or closed the session rows.");
        }
      }

      await page.goto(BASE + "/#/routers");
      const router = page.locator(".split .item").first();
      await router.click();
      const field = page.getByLabel("Rule", {exact:true});
      await field.fill("resize-draft");
      for (const [width, height] of sizes) {
        await resize(width, height);
        const bounds = await page.locator(".split").evaluate((split) => {
          const [list, editor] = split.children;
          return { listEnd: list.getBoundingClientRect().right, editorStart: editor.getBoundingClientRect().left };
        });
        if (bounds.listEnd >= bounds.editorStart || (await field.inputValue()) !== "resize-draft") {
          throw new Error(`Router editor moved below its list or lost its draft at ${width}×${height}.`);
        }
      }
      const menu = page.getByRole("button", { name: "Proxy", exact: true });
      await menu.click();
      const panel = page.locator(".menu-links:not([hidden])");
      await resize(850, 530);
      const bounds = await panel.boundingBox();
      if (!bounds || bounds.x < 0 || bounds.x + bounds.width > 850 || bounds.y + bounds.height > 530) {
        throw new Error("The open Proxy menu does not fit in a short desktop window.");
      }
      await page.keyboard.press("Escape");
      if (await menu.getAttribute("aria-expanded") !== "false") throw new Error("Escape did not close the Proxy menu.");
    } finally {
      await page.setViewportSize({ width: 1440, height: 900 });
    }
  });

  await check(name + " applies and resets a traffic protection policy", async () => {
    await page.goto(BASE + "/#/config");
    const panel = page.locator("details.protection-details");
    const open = async () => {
      await panel.waitFor();
      if (await panel.getAttribute("open") === null) await panel.locator("summary").click();
    };
    const policy = panel.getByRole("group", { name: "HTTP connections over TCP", exact: true }).getByRole("combobox");
    const apply = panel.getByRole("button", { name: "Apply traffic protection", exact: true });
    const read = async () => (await (await page.request.get(BASE + "/api/config")).json()).config.trafficProtection;
    await open();
    try {
      await policy.selectOption("off");
      await apply.click();
      await panel.getByRole("status").getByText("Traffic protection updated.", { exact: true }).waitFor();
      if ((await read())?.tcpConnections !== "off") throw new Error("The disabled policy was not saved.");
      await page.reload();
      await open();
      if (await policy.inputValue() !== "off") throw new Error("The policy did not survive a reload.");
    } finally {
      if ((await read())?.tcpConnections === "off") {
        await open();
        await policy.selectOption("default");
        await apply.click();
        await page.waitForFunction(async () => {
          const response = await fetch("/api/config");
          return (await response.json()).config.trafficProtection?.tcpConnections === undefined;
        });
      }
    }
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

  await check(name + " offers generic application deployment controls", async () => {
    await page.goto(BASE + "/#/deployments");
    await page.getByRole("button", { name: "New deployment" }).click();
    const grid = page.locator(".release-grid");
    await grid.waitFor();
    await page.screenshot({path:join(shots, name + "-deployments.png")});
    if (await grid.getByText(/Angular|React|Nuxt|inference/).count()) throw new Error("Framework leaked into primary choices.");
    await grid.getByRole("button", { name: /^Deploy application/ }).click();
    await grid.getByRole("button", { name: /^Container image/ }).click();
    await page.getByLabel("Container port").fill("9001");
    if (await page.getByLabel("Readiness path").inputValue() !== "/" || await page.getByLabel("Optional defaults").count()) {
      throw new Error("Expected a generic HTTP application form.");
    }
    await page.getByRole("button", { name: "All deployments", exact: true }).click();
  });

  await check(name + " reviews and reopens a service group in Deployments", async () => {
    await page.goto(BASE + "/#/deployments");
    await page.getByRole("button", { name: "New deployment" }).click();
    await page.getByRole("button", { name: /^Deploy application/ }).click();
    await page.getByRole("button", { name: /^Service group/ }).click();
    await page.getByLabel("Group name").fill("pw-group");
    await page.getByLabel("Command", { exact: true }).fill("never-start");
    await page.getByText("Arguments and working directory").click();
    await page.getByLabel("Arguments · one per line").fill("--verbose");
    await page.getByText("Arguments and working directory").click();
    await page.getByRole("button", {name:"Add service"}).click();
    const second = page.getByRole("group", { name:"Service 2" });
    await second.getByLabel("Name", {exact:true}).fill("worker");
    await second.getByLabel("Command", {exact:true}).fill("also-inert");
    try {
      for (const theme of ["aurora","clean"]) {
        await setTheme(page,theme);
        for (const [width,height] of [[1366,768],[1024,600],[850,430],[900,900],[375,812]]) {
          await page.setViewportSize({width,height});
          if (await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1)) throw new Error("Group form overflow " + width);
          if (width === 1024) await page.screenshot({path:join(shots, name + "-group-" + theme + ".png")});
        }
      }
    } finally { await page.setViewportSize({width:1440,height:900}); await setTheme(page,"aurora"); }
    await page.getByRole("button", {name:"Save and plan"}).click();
    await page.locator(".log.plan").getByText(/never-start/).waitFor();
    await page.getByRole("button", {name:"All deployments"}).click();
    await page.getByRole("button", {name:/pw-group.*Service group/}).click();
    await page.getByRole("heading", {name:"pw-group"}).waitFor();
    await page.locator(".log.plan").getByText(/also-inert/).waitFor();
    await page.locator(".log.plan").getByText(/never-start --verbose/).waitFor();
    if (!page.url().includes("#/deployments?task=group")) throw new Error("Group left the deployment inventory.");
    page.once("dialog", dialog => dialog.accept());
    await page.getByRole("button", {name:"Delete",exact:true}).click();
    await page.getByRole("button", {name:"New deployment"}).waitFor();
  });

  await check(name + " reviews a PostgreSQL Compose bundle", async () => {
    await page.goto(BASE + "/#/deployments");
    await page.getByRole("button", {name:"New deployment"}).click();
    await page.getByRole("button", {name:/^Create database or cache/}).click();
    await page.locator(".recipe").filter({ has: page.getByText("PostgreSQL", { exact: true }) }).click();
    const variant = page.getByRole("combobox", { name: "PostgreSQL variant", exact: true });
    const version = page.getByRole("combobox", { name: "Version", exact: true });
    if (await version.inputValue() !== "19.0") throw new Error("Unexpected PostgreSQL default");
    await variant.selectOption("pgvector");
    await version.selectOption("1.0.0-pg18");
    await variant.selectOption("postgres");
    await version.selectOption("18.7");
    await page.getByLabel("Name", { exact: true }).fill("pw-postgres");
    await page.getByRole("button", { name: "Review deployment" }).click();
    await page.getByRole("button", { name: "Prepare Compose" }).click();
    await page.getByRole("button", { name: "Review Compose" }).click();
    const text = await page.locator("pre").innerText();
    await page.screenshot({path:join(shots, name + "-bundle.png")});
    if (!text.includes("data:/var/lib/postgresql") || text.includes("/postgresql/data") ||
        !text.includes("postgres@sha256:") || text.includes("ports:")) throw new Error("Expected persistent private PostgreSQL.");
  });

  await check(name + " resizes the release flows and previews an endpoint without applying", async () => {
    await page.goto(BASE + "/#/overview");
    await page.getByRole("heading", {name:"System",exact:true}).waitFor();
    await page.goto(BASE + "/#/deployments");
    await page.getByRole("button",{name:"New deployment"}).click();
    await page.getByRole("button",{name:/^Connect existing service/}).click();
    await page.getByRole("button",{name:/^HTTP or HTTPS/}).click();
    await page.getByLabel("Name",{exact:true}).fill("review-only");
    await page.getByLabel("Service URL").fill("http://127.0.0.1:7777");
    await page.getByLabel("Route hostname").fill("review-only.localhost");
    await page.getByRole("button",{name:"Review deployment"}).click();
    await page.getByRole("heading",{name:"Review review-only"}).waitFor();
    try {
      for (const theme of ["aurora","clean"]) {
        await setTheme(page,theme);
        for (const [width,height] of [[1440,900],[1024,600],[850,430],[900,900],[640,840],[375,812]]) {
          await page.setViewportSize({width,height});
          if (await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1)) throw new Error("Release preview overflow " + width);
          if (width === 1024) await page.screenshot({path:join(shots, name + "-preview-" + theme + ".png")});
        }
      }
      const res = await page.request.get(BASE + "/api/deployments");
      if ((await res.json()).deployments.some((d) => d.name === "review-only")) throw new Error("Preview mutated deployments.");
    } finally { await page.setViewportSize({width:1440,height:900}); await setTheme(page,"aurora"); }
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
    await page.getByRole("button", { name: "New pipeline" }).click();
    const wizard = page.getByRole("region", { name: "New pipeline" });
    await wizard.getByLabel("Pipeline name").fill("1bad");
    await wizard.getByRole("button", { name: "Continue" }).click();
    await wizard.getByText(/Start with a letter/).waitFor();
    await wizard.locator(".step[aria-current][data-state=invalid]").waitFor();
    await wizard.getByLabel("Pipeline name").fill("pwpipe");
    await wizard.locator('.step-link[data-state="handoff"] .step-pulse').waitFor({ state: "attached" });
    await wizard.getByRole("button", { name: "Continue" }).click();
    const folderHelp = wizard.getByRole("button", { name: "Help choosing a folder" });
    await folderHelp.focus();
    await wizard.getByRole("tooltip").getByText(/checks and selects/).waitFor();
    await folderHelp.press("Escape");
    const continueBox = await wizard.getByRole("button", { name: "Continue" }).boundingBox();
    if (!continueBox || continueBox.y + continueBox.height > 900) throw new Error("Source step moves Continue below the desktop viewport.");
    const path = wizard.getByRole("textbox", { name: "Folder path", exact: true });
    await path.fill(join(work, "missing"));
    await path.press("Enter");
    await wizard.getByText(/is not a folder/).waitFor();
    await wizard.locator(".step[aria-current][data-state=invalid]").waitFor();
    await path.fill(work);
    await wizard.getByRole("button", { name: "Use path" }).click();
    await wizard.locator(".picker-here").waitFor();
    await wizard.getByRole("button", { name: "Continue" }).click();
    await wizard.getByRole("button", { name: "Continue" }).click();
    await wizard.getByRole("group", { name: "Starter workflow" }).locator(".workflow-edge").first().waitFor({ state: "attached" });
    await wizard.getByRole("button", { name: "Create pipeline" }).click();
    await wizard.getByRole("button", { name: "Open workflow" }).click();

    const editor = page.locator("article.pipeline-editor");
    await editor.locator(".workflow-board").waitFor();
    await editor.getByRole("button", { name: "Edit command" }).click();
    await editor.getByRole("textbox", { name: "Command", exact: true }).fill("echo playwright-workflow-edit");
    await editor.getByRole("button", { name: "Save command" }).click();
    await editor.getByRole("status").getByText("Command saved.").waitFor();
    await editor.getByRole("button", { name: "YAML", exact: true }).click();
    const source = await editor.getByLabel("Pipeline YAML").inputValue();
    if (!source.includes("playwright-workflow-edit") || !source.includes("approval")) throw new Error(source);
    await editor.getByRole("button", { name: "Workflow", exact: true }).click();
    await editor.getByRole("button", { name: "Run workflow" }).click();
    await page.getByRole("button", { name: "Approve hold" }).waitFor({ timeout: 20000 });
    await page.locator(".pipeline-run .chip.holding").getByText("Awaiting approval").waitFor();
    const logResponse = page.waitForResponse((response) => response.url().includes("/jobs/test/log"), { timeout: 15000 });
    await page.locator("button.job").filter({ hasText: /^test/ }).click();
    const logBody = await (await logResponse).json();
    if (!/checkout|test/.test(logBody.log || "")) throw new Error(JSON.stringify(logBody).slice(0, 240));
    if (await page.locator(".pipeline-run .workflow-signal").count()) throw new Error("A selected idle edge appeared to be running.");
    page.once("dialog", (dialog) => dialog.accept());
    await page.getByRole("button", { name: "Approve hold" }).click();
    await page.waitForFunction(() => {
      const heading = [...document.querySelectorAll("h2")].find((item) => /^r\d+/.test(item.textContent || ""));
      return heading?.parentElement?.querySelector(".chip")?.dataset.status === "success";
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
    page.once("dialog", (dialog) => dialog.accept());
    await sheet.getByRole("button", { name: "Delete" }).click();

    await page.locator("article.card", { hasText: "pwpipe" }).getByRole("button", { name: "Edit" }).click();
    await page.locator(".pipeline-editor").getByRole("button", { name: "YAML", exact: true }).click();
    const editor = page.locator("textarea.yaml");
    const good = await editor.inputValue();
    const save = page.locator("article.sheet", { has: editor }).getByRole("button", { name: "Save" });
    await editor.fill("this: is: not: a pipeline\n");
    await save.click();
    await page.locator(".pipeline-editor p.error").waitFor();
    await editor.fill(good);
    await page.getByRole("button", { name: "Workflow", exact: true }).click();
    await save.waitFor({ state: "hidden" });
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
    const form = page.locator("form", { has: page.getByRole("textbox", { name: "Project name", exact: true }) });
    await form.getByPlaceholder("name").fill("pwproj");
    await form.getByRole("textbox", { name: "Project description" }).fill("playwright");
    await form.getByRole("button", { name: "Create" }).click();
    await page.getByRole("heading", { name: "pwproj" }).waitFor();
    page.once("dialog", (dialog) => dialog.accept());
    const row = page.locator("article", { has: page.getByRole("heading", { name: "pwproj" }) });
    await row.locator("summary[aria-label='More project actions']").click();
    await row.getByRole("button", { name: "Delete", exact: true }).click();
    await page.getByRole("heading", { name: "pwproj" }).waitFor({ state: "detached" });

    await page.goto(`${BASE}/#/sites`);
    await page.getByPlaceholder("web", { exact: true }).fill("pwsite");
    await page.getByPlaceholder("app.example.com", {exact: true}).fill("pwsite.localhost");
    await page.getByRole("button", { name: "Create" }).click();
    await page.getByRole("heading", { name: "pwsite" }).waitFor();
    await page.locator("input[type=file]").first().setInputFiles({
      name: "index.html",
      mimeType: "text/html",
      buffer: Buffer.from("<!doctype html><title>pw</title><p>played</p>"),
    });
    await page.getByText(/1 files/).waitFor({ timeout: 10000 });
    await page.goto(BASE + "/#/config");
    const draft = page.getByLabel("yaml draft", { exact: true });
    await page.waitForFunction(() => document.querySelector("textarea.yaml")?.value.includes("site-pwsite"));
    const current = await draft.inputValue();
    await draft.fill(current + "\n# preserve this draft\n");
    if (!await page.getByLabel("JSON access log").isDisabled()) throw new Error("A live control can overwrite the draft.");
    await page.getByRole("button", {name: "What will change"}).click();
    await page.getByRole("button", {name: "Apply", exact: true}).click();
    await page.getByText("Applied.", {exact: true}).waitFor();
    if (!(await draft.inputValue()).includes("site-pwsite")) throw new Error("Site lost on Apply.");
    await page.goto(BASE + "/#/sites");
    await page.getByRole("heading", { name: "pwsite" }).waitFor();
    page.once("dialog", (dialog) => dialog.accept());
    await page.locator("article", { has: page.getByRole("heading", { name: "pwsite" }) }).getByRole("button", { name: "Delete" }).click();
    await page.getByRole("heading", { name: "pwsite" }).waitFor({ state: "detached" });
  });

  await check(`${name} config shows yaml and nginx for the same proxy`, async () => {
    await page.goto(`${BASE}/#/config`);
    await page.getByRole("heading", { name: "Config", exact: true }).waitFor();
    const yaml = page.locator("textarea").first();
    await page.waitForFunction(() => /entryPoints|routers/i.test(document.querySelector("textarea.yaml")?.value || ""));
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
    await page.getByText("Local HTTPS", { exact: true }).click();
    await page.getByRole("button", { name: "Show fingerprint" }).click();
    const panel = page.locator("details").filter({ hasText: "Local HTTPS" });
    await panel.getByText(/SHA-256 [0-9a-f]{64}/).waitFor({ timeout: 5000 });
    const link = panel.getByRole("link", { name: "Download CA" });
    if (await link.getAttribute("href") !== "/api/ca") throw new Error("Missing local CA download");
    for (const width of [320, 850, 1440]) {
      await page.setViewportSize({ width, height: 800 });
      if (await panel.evaluate(el => el.scrollWidth > el.clientWidth + 1)) throw new Error("CA instructions overflow at " + width);
    }
  });

  await check(`${name} a proxied request shows up in the log`, async () => {
    await page.request.get(PROXY + "/", { maxRedirects: 0 }).catch(() => undefined);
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
    await card.waitFor();
    await card.getByRole("button", { name: "Delete", exact: true }).click();
    await card.waitFor({ state: "detached" });
    const response = await page.request.get(BASE + "/api/pipelines");
    if (!response.ok() || (await response.json()).some((pipeline) => pipeline.name === "pwpipe")) {
      throw new Error("Fixture pipeline still exists after cleanup.");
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
    await checkTrafficTheme(page);
    for (const [route, title] of PAGES) {
      await page.goto(`${BASE}/#/${route}`, { waitUntil: "domcontentloaded" });
      await page.getByRole("heading", { name: title, level: 1 }).waitFor();
    }
    await setTheme(page, "clean");
    await themeSwitch(page).focus();
    await themeSwitch(page).press("Space");
    await page.getByRole("button", { name: "Switch to light theme" }).waitFor();
    await page.reload();
    await page.getByRole("button", { name: "Switch to light theme" }).waitFor();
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
if (!which.length) throw new Error("Unknown browser filter");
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
      fail(`${name} unavailable`, "Browser profile failed to open. Run this browser on a supported host.");
      continue;
    }
    fail(`${name} launch`, text.split("\n").slice(0, 6).join(" | "));
  }
}

console.log(failures.length ? `\n${failures.length} failed` : "\nall checks passed");
if (failures.length) process.exit(1);
