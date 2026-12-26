// Invoked by lab-plugins.py against a temporary, isolated daemon.
import { createRequire } from "node:module";
import { join } from "node:path";
import assert from "node:assert/strict";
const { chromium } = createRequire(new URL("../ui/package.json", import.meta.url))("playwright");
const [base, system, hostinger] = process.argv.slice(2);
const browser = await chromium.launch();
const shots = process.env.PINGHUB_BROWSER_ARTIFACTS;
try {
  const page = await browser.newPage();
  const errors = [];
  page.on("pageerror", e => errors.push(e.message));
  page.setDefaultTimeout(7000);
  assert.ok((await page.request.post(base + "/api/login", { data: { user: "admin", password: process.env.PINGHUB_ADMIN_PASSWORD } })).ok());
  await page.goto(base + "/#/plugins");
  const button = name => page.getByRole("button", { name, exact: true });
  async function install(path) {
    await button("Add monitor").click();
    await page.locator(".plug-file input:enabled").setInputFiles(path);
    await button("Approve and install").click();
  }
  await button("Add monitor").click();
  await page.locator(".plug-catalog").waitFor();
  assert.equal(await page.locator(".plug-catalog button").count(), 11);
  for (const theme of ["aurora","clean"]) {
    await page.evaluate(t=>document.documentElement.dataset.theme=t,theme);
    for (const [width,height] of [[1440,900],[1024,600],[850,430],[390,844],[320,640]]) {
      await page.setViewportSize({width,height});
      assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth), width);
      if (shots && [1440,850,390].includes(width)) await page.screenshot({path:join(shots,"catalog-"+theme+"-"+width+".png"),fullPage:true});
    }
  }
  for (const [label, hint] of [["Notification health","Enable any source"], ["Storage health","Enable storage"]]) {
    await page.getByRole("button", {name: new RegExp(label)}).click();
    await page.getByText("Connect this feed", {exact:true}).click();
    assert.ok((await page.locator(".plug-review details.plug-hint").innerText()).includes(hint));
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth), 320);
    await button("Cancel").click();
  }
  await page.getByRole("button",{name:/System readings/}).click();
  await button("Check readings once").click();
  await button("Enable monitoring").waitFor();
  for(const theme of ["aurora","clean"]){
    await page.evaluate(t=>document.documentElement.dataset.theme=t,theme);
    for(const [width,height] of [[1440,900],[1280,720],[1024,600],[900,900],[850,430],[390,844],[320,640]]){
      await page.setViewportSize({width,height});
      assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth),width);
      if(shots && [1440,850,390].includes(width))await page.screenshot({path:join(shots,"review-"+theme+"-"+width+".png"),fullPage:true});
    }
  }
  await button("Cancel").click();
  await button("Close").click();
  await page.setViewportSize({width:1280,height:720});
  await install(system);
  await button("Approve and enable").click();
  await button("Disable").waitFor();
  await page.getByText("Advanced settings",{exact:true}).click();
  await page.getByLabel("Poll interval (seconds)").fill("120");
  await button("Save settings").click();
  await page.waitForFunction(() => document.querySelector("input[name=interval]")?.defaultValue === "120");
  await page.goto(base + "/#/overview");
  await page.locator(".monitor-strip a").click();
  await button("Disable").click();
  await button("Approve and enable").waitFor();
  await page.locator("summary").filter({ hasText: "Activity and package controls" }).click();
  page.once("dialog", d => d.accept());
  await button("Uninstall").click();
  await page.getByText("No monitors installed").waitFor();
  await install(hostinger);
  await button("List my VPS instances").waitFor();
  const url = base + "/api/plugins";
  const installed = (await (await page.request.get(url)).json()).plugins[0];
  assert.equal(installed.info.manifest.source, "hostinger");
  // Simulate only provider-backed actions. No API token or public network is used.
  const vm = { id: 24, created: "2026-01-01T00:00:00Z", hostname: "demo.example.test", plan: "KVM 4", ips: ["192.0.2.42"], cpus: 4, memoryMB: 16384, diskMB: 200000, bandwidthMB: 8000000, state: "running" };
  let bound;
  let polls = 0;
  await page.route("**/api/plugins**", async route => {
    const req = route.request();
    if (req.method() === "GET") {
      polls++;
      if (!bound) return route.continue();
      if (req.url() === url) return route.fulfill({ json: { plugins: [bound], tokenConfigured: true, trustConfigured: true } });
      return route.fulfill({ json: bound });
    }
    const data = req.postDataJSON();
    if (data.action === "machines") return route.fulfill({ json: [vm] });
    if (data.action === "inventory") {
      assert.deepEqual(data.grants, ["provider.inventory.read"]);
      return route.fulfill({ json: { backups: ["2026-12-09"], actions: [], snapshot: null } });
    }
    if (data.action !== "enable") return route.abort();
    assert.deepEqual(data.machine, vm);
    assert.deepEqual(data.grants, installed.info.manifest.permissions);
    const now = Math.floor(Date.now()/1000);
    const history = Array.from({ length: 72 }, (_, i) => [now - (71-i)*300,
      i === 23 ? null : Math.round(29+10*Math.sin(i/4)+4*Math.sin(i/1.4)+(i > 45 ? 29 : 0)),
      i < 54 ? 0 : 2 + Math.sin(i)*1.5, i < 54 ? 100 : 50]);
    const cpu = history.at(-1)[1], throttled = history.at(-1)[2];
    bound = { ...installed, enabled: true, generation: 2, binding: vm, cursor: "fixture", audit: [], history, next: now+300,
      summary: { ...installed.summary, state: "throttled", timestamp: now, alert: true },
      latest: { timestamp: now, values: [cpu,throttled,50,5342223456,20987654321,235567,6462662,840200],
        local: { rps: 68.7, p95Ms: 210, errorRatio: .002, at: now,
          routes: [{ name: "landing", requests: 391, rps: 6.52, errors: 0, p95Ms: 32 }, { name: "api", requests: 3731, rps: 62.18, errors: 8, p95Ms: 215 }],
          processes: [{ pid: 42, project: "Demo", service: "api", hostPercent: 12.7, memory: 124412345, ready: true }] },
        before: { rps: 60, p95Ms: 97, errorRatio: 0, at: now-300, processes: [] } } };
    return route.fulfill({ json: bound });
  });
  assert.ok(await button("Confirm VPS and enable").isDisabled());
  await button("List my VPS instances").click();
  await page.getByRole("radio", { name: /Created 2026-01-01T00:00:00Z/ }).check();
  await button("Confirm VPS and enable").click();
  await page.getByText("Throttling observed").waitFor();
  await button("Read backups, snapshot and actions").click();
  await page.getByText(/Recent backups/).waitFor();
  for (const theme of ["aurora", "clean"]) {
    await page.evaluate(t => document.documentElement.dataset.theme = t, theme);
    for (const [width, height] of [[1440,900],[1280,720],[1024,600],[900,900],[850,430],[390,844]]) {
      await page.setViewportSize({width,height});
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth),width,theme + " " + width);
      // Eight readings should always fill their last row at resize breakpoints.
      assert.equal(await page.evaluate(() => {
        const boxes = Array.from(document.querySelectorAll(".plug-values div"), el => el.getBoundingClientRect());
        return boxes.length === 8 && Math.abs(boxes[7].right - Math.max(...boxes.map(b => b.right))) < 1;
      }), true);
      if (shots && [1440,850,390].includes(width)) await page.screenshot({path:join(shots,"simulated-"+theme+"-"+width+".png"),fullPage:true});
    }
  }
  await page.evaluate(() => {
    Object.defineProperty(document, "hidden", { configurable: true, value: true });
    document.dispatchEvent(new Event("visibilitychange"));
  });
  const stopped = polls;
  await page.waitForTimeout(3350);
  assert.equal(polls,stopped);
  assert.deepEqual(errors,[]);
} finally { await browser.close(); }
