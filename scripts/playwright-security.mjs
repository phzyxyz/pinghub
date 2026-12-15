// Run with lab-security.py. All accounts and device state belong to this process.
import { createRequire } from "node:module";
import { readFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { createHmac } from "node:crypto";
import assert from "node:assert/strict";

const { chromium } = createRequire(new URL("../ui/package.json", import.meta.url))("playwright");
const input = JSON.parse(readFileSync(0, "utf8"));
const browser = await chromium.launch();
try {
  const page = await browser.newPage({ viewport: { width: 1024, height: 600 } });
  page.setDefaultTimeout(12000);
  const device = await page.context().newCDPSession(page);
  await device.send("WebAuthn.enable");
  await device.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  const button = (name) => page.getByRole("button", { name, exact: true });
  const label = (name) => page.getByLabel(name, { exact: true });
  const heading = (name) => page.getByRole("heading", { name, exact: true }).waitFor();
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.name));
  // Keep OS notifications inside the test context.
  await page.addInitScript(() => {
    window.deliveredAlerts = 0;
    Object.defineProperty(window, "Notification", {
      value: class {
        static permission = "granted";
        static async requestPermission() {
          return "granted";
        }
        constructor() {
          window.deliveredAlerts++;
        }
      },
    });
  });
  await page.goto(input.url);
  await heading("Create administrator");
  const help = page.getByText("Where do I find the setup code?", { exact: true });
  await help.click();
  await page.getByText(/sudo journalctl/).waitFor();
  await page.setViewportSize({ width: 320, height: 640 });
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  await help.click();
  await page.setViewportSize({ width: 1024, height: 600 });
  await label("Setup code").fill("123456");
  await label("New password").fill(input.password);
  await label("Confirm password").fill(input.password);
  await page.getByLabel("Set up an authenticator now").check();
  await button("Continue").click();
  await page.getByRole("alert").filter({ hasText: "64-character setup code" }).waitFor();
  await label("Setup code").fill(input.token);
  await button("Continue").click();
  await heading("Add an authenticator");
  const key = await page.locator(".access-qr code").textContent();
  const bits = Array.from(key, (c) =>
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0"),
  ).join("");
  const bytes = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const digest = createHmac("sha1", bytes).update(counter).digest();
  const otp = String((digest.readUInt32BE(digest[19] & 15) & 0x7fffffff) % 1000000).padStart(6, "0");
  await label("Six-digit code").fill(otp);
  await button("Create account").click();
  await heading("Save your recovery codes");
  const codes = await page.locator(".access-list code").allTextContents();
  assert.equal(codes.length, 10);
  await button("I saved the codes").click();
  await heading("System");
  await button("Runtime").click();
  await page.getByRole("link", { name: "Account security", exact: true }).click();
  await heading("Account security");
  await button("Add passkey").click();
  await label("Device name").fill("Test laptop");
  await button("Register passkey").click();
  await page.getByText("Test laptop", { exact: true }).waitFor();
  await button("Sign out").click();
  await heading("Sign in");
  await button("Use a passkey").click();
  await heading("Account security");
  await page.getByText("Test laptop", { exact: true }).waitFor();
  await button("Sessions").click();
  await page.getByText("This browser", { exact: true }).waitFor();
  await button("Login history").click();
  await page.getByText("Passkey", { exact: true }).waitFor();
  await button("Users").click();
  await button("Add user").click();
  await label("Username").fill("observer");
  await button("Create user").click();
  await heading("Temporary password");
  const temporary = await page.locator(".access-list code").textContent();
  await button("Done").click();
  await page.getByText("observer · Viewer", { exact: true }).waitFor();

  for (const theme of ["clean", "aurora"]) {
    if ((await page.locator("html").getAttribute("data-theme")) !== theme)
      await page.getByRole("button", { name: /Switch to .* theme/ }).click();
    for (const [width, height] of [
      [1440, 900],
      [1024, 600],
      [900, 900],
      [850, 430],
      [390, 844],
    ]) {
      await page.setViewportSize({ width, height });
      for (const section of [
        "Users",
        "Sessions",
        "Login history",
        "Sign-in methods",
        "Alerts",
        "Activity",
        "Protection",
      ]) {
        await (
          section === "Alerts" ? page.getByRole("button", { name: /^Alerts/ }) : button(section)
        ).click();
        if (section === "Activity")
          await page.getByText("Create viewer · observer", { exact: true }).first().waitFor();
        assert(
          await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1),
          section + " overflow " + width,
        );
        if (
          process.env.PINGHUB_BROWSER_ARTIFACTS &&
          [850, 1024].includes(width) &&
          ["Sign-in methods", "Users", "Activity", "Protection"].includes(section)
        ) {
          mkdirSync(process.env.PINGHUB_BROWSER_ARTIFACTS, { recursive: true });
          await page.screenshot({
            path: join(
              process.env.PINGHUB_BROWSER_ARTIFACTS,
              "security-" + section.split(" ")[0] + "-" + theme + "-" + width + ".png",
            ),
            fullPage: true,
          });
        }
      }
    }
  }
  await page.setViewportSize({ width: 1024, height: 600 });
  await button("Sign out").click();
  await label("User").fill("observer");
  await label("Password").fill(temporary);
  await button("Enter").click();
  await heading("Choose your password");
  await label("New password").fill(input.password + "-viewer");
  await label("Confirm password").fill(input.password + "-viewer");
  await button("Save password").click();
  await heading("Account security");
  await button("Sessions").waitFor();
  assert.equal(await button("Users").count(), 0);
  await button("Sign out").click();
  await label("User").fill("admin");
  await label("Password").fill(input.password);
  await button("Use recovery code").click();
  await label("Recovery code").fill(codes[0]);
  await button("Enter").click();
  await heading("Account security");
  await page.getByText(/9 recovery codes left/).waitFor();
  page.once("dialog", (d) => d.accept());
  await button("Remove").click();
  await page.getByText("Passkey removed.", { exact: true }).waitFor();
  await button("Protection").click();
  await page.getByText("Allowed addresses", { exact: false }).first().click();
  await page.getByLabel("Restrict dashboard access by IP").check();
  const addresses = page.getByLabel("Allowed IPs or CIDR networks");
  await addresses.fill("192.0.2.1");
  await button("Review settings").click();
  await page.getByText(/excludes your current address/).waitFor();
  await addresses.fill("");
  await button("Add my address").click();
  await page.getByLabel("Require MFA for administrators").check();
  await button("Review settings").click();
  await heading("Review changes");
  assert(await button("Apply protection").isDisabled());
  await page.getByLabel(/I have saved my recovery/).check();
  await button("Apply protection").click();
  await page.getByText("Protection settings saved.").waitFor();
  await button("Activity").click();
  await page.getByLabel("Search activity").fill("Apply console policy");
  await page.getByText("Apply console policy", { exact: true }).first().waitFor();
  await button("Sign-in methods").click();
  assert.equal(await button("Disable").count(), 0);
  const alertsTab = page.getByRole("button", { name: /^Alerts/ });
  await alertsTab.click();
  await button("Mark all read").click();
  await page.getByText("Alerts marked as read.").waitFor();
  await button("Enable notifications").click();
  await button("Turn notifications off").waitFor();
  const other = await browser.newPage();
  other.setDefaultTimeout(12000);
  await other.goto(input.url);
  await other.getByLabel("Password", { exact: true }).fill(input.password);
  await other.getByRole("button", { name: "Use recovery code", exact: true }).click();
  await other.getByLabel("Recovery code", { exact: true }).fill(codes[1]);
  await other.getByRole("button", { name: "Enter", exact: true }).click();
  await other.getByRole("heading", { name: "System", exact: true }).waitFor();
  await button("Refresh").click();
  await page.getByText("New browser sign-in", { exact: true }).first().waitFor();
  await button("Mark all read").waitFor();
  await page.waitForFunction(() => window.deliveredAlerts > 0);
  await button("Sessions").click();
  await button("End my other sessions").waitFor();
  page.once("dialog", (d) => d.accept());
  await button("Sign out everywhere").click();
  await heading("Sign in");
  await other.reload();
  await other.getByRole("heading", { name: "Sign in", exact: true }).waitFor();
  await other.close();
  assert.equal(await button("Use a passkey").count(), 0);
  assert.deepEqual(errors, []);
} finally {
  await browser.close();
}
