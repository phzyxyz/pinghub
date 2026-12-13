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
    await page.getByLabel("User",{exact:true}).fill(name);
    await page.getByLabel("Password",{exact:true}).fill(password);
    await page.getByLabel(/Authenticator code/).fill(code);
    await page.getByRole("button",{name:"Enter"}).click();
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
  await page.getByRole("button",{name:"Sign out"}).click();
  await page.getByRole("heading",{name:"Sign in"}).waitFor();
  assert.equal(await page.getByLabel("Service URL").count(),0);
} finally {
  await browser.close();
}
