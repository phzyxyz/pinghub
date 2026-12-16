import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";

const { chromium } = createRequire(new URL("../ui/package.json", import.meta.url))("playwright");
const input = JSON.parse(readFileSync(0, "utf8"));
const browser = await chromium.launch();
try {
  const page = await browser.newPage();
  page.setDefaultTimeout(7500);
  const api = [];
  page.on("request", (request) => {
    const path = new URL(request.url()).pathname;
    if (path.startsWith("/api/")) api.push(path);
  });
  await page.goto(input.url + "/#/config");
  const login = async (name, password, code = "") => {
    await page.getByLabel("Username",{exact:true}).fill(name);
    await page.getByLabel("Password",{exact:true}).fill(password);
    assert.equal(await page.locator("[autocomplete=one-time-code]").count(), 0);
    await page.getByRole("button",{name:"Sign in",exact:true}).click();
    if (code) {
      await page.getByLabel("Authenticator code").fill(code);
      assert.equal(await page.getByRole("button",{name:"Use a recovery code"}).count(),0);
      await page.getByRole("button",{name:"Verify",exact:true}).click();
    }
  };
  await login("viewer", input.viewer);
  await page.getByText("Monitor only").waitFor();
  await page.getByText("Telemetry online").waitFor();
  await page.goto(input.url + "/#/deployments?task=proxy");
  await page.reload();
  await page.getByText("Telemetry online").waitFor();
  assert.equal(await page.getByRole("link",{name:"Add reverse proxy"}).count(),0);
  assert.equal(await page.getByText("Manage services").count(),0);
  assert(api.every(p => ["/api/overview","/api/login","/api/session"].includes(p)));
  await page.getByRole("button",{name:"Sign out"}).click();
  await login("admin",input.admin,input.code);
  await page.getByLabel("Service URL").waitFor();
  await page.getByRole("link",{name:"System", exact:true}).click();
  await page.getByLabel("First deployment").waitFor();
  await page.getByRole("link",{name:"Add reverse proxy"}).click();
  await page.getByLabel("Service URL").fill(input.app);
  await page.getByLabel("Route hostname").fill("api.localhost");
  await page.getByLabel("Readiness path").fill("/health");
  await page.getByRole("button",{name:"Review route"}).click();
  await page.getByRole("button",{name:"Connect service"}).click();
  await page.getByRole("link",{name:"View routing and TLS"}).click({timeout:15000});
  await page.getByText("Private CA",{exact:true}).waitFor();
  await page.getByRole("link",{name:"Deployment",exact:true}).click();
  await page.getByRole("heading",{name:"api-localhost"}).waitFor();
  await page.reload();
  page.once("dialog", dialog => dialog.accept());
  await page.getByRole("button",{name:"Disconnect",exact:true}).click();
  await page.getByText("Disconnected",{exact:true}).first().waitFor({timeout:15000});
  assert.equal((await page.request.get(input.app + "/health")).status(),200);
  await page.getByRole("link",{name:"System",exact:true}).click();
  await page.getByLabel("First deployment").waitFor();
  await page.getByRole("button",{name:"Sign out"}).click();
  await page.getByRole("heading",{name:"Sign in"}).waitFor();
  assert.equal(await page.getByLabel("Service URL").count(),0);
} finally {
  await browser.close();
}
