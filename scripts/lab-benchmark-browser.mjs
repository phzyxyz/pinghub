import { createRequire } from "node:module";
import { stdin, stdout } from "node:process";
import readline from "node:readline";

const { chromium } = createRequire(new URL("../ui/package.json", import.meta.url))("playwright");
const base = process.argv[2];
const browser = await chromium.launch({ args: ["--disable-background-timer-throttling"] });
let context;
let consolePage;
let otherPage;
let view = "closed";
let requests = 0;
let visibility = "closed";

function reply(result) { stdout.write(JSON.stringify(result) + "\n"); }

async function configure(mode) {
  if (mode === "closed") {
    await context?.close();
    context = consolePage = otherPage = undefined;
    visibility = "closed";
  } else {
    if (!context) {
      context = await browser.newContext();
      consolePage = await context.newPage();
      consolePage.on("request", (request) => { if (new URL(request.url()).pathname === "/api/overview") requests++; });
      await consolePage.goto(base + "/#/overview");
      await consolePage.getByLabel("Username", { exact: true }).fill("admin");
      await consolePage.getByLabel("Password", { exact: true }).fill("pinghub-lab-bench");
      await consolePage.getByRole("button", { name: "Sign in", exact: true }).click();
      await consolePage.getByRole("heading", { name: "System", exact: true }).waitFor();
    }
    if (mode === "hidden") {
      otherPage ||= await context.newPage();
      await otherPage.bringToFront();
      if (await consolePage.evaluate(() => document.visibilityState) !== "hidden") {
        // Headless Chromium can keep every tab visible. Exercise the same
        // visibility event and clearly identify the emulation in the results.
        await consolePage.evaluate(() => {
          Object.defineProperty(document, "hidden", { value: true, configurable: true });
          document.dispatchEvent(new Event("visibilitychange"));
        });
        visibility = "hidden-event-emulated";
      } else visibility = "hidden";
    } else {
      await consolePage.bringToFront();
      await consolePage.evaluate(() => {
        if (Object.hasOwn(document, "hidden")) {
          Reflect.deleteProperty(document, "hidden");
          document.dispatchEvent(new Event("visibilitychange"));
        }
      });
      visibility = await consolePage.evaluate(() => document.visibilityState);
    }
  }
  view = mode;
}

try {
  reply({ ready: true });
  const input = readline.createInterface({ input: stdin, crlfDelay: Infinity });
  for await (const raw of input) {
    try {
      const command = JSON.parse(raw);
      if (command.mode) await configure(command.mode);
      if (command.exit) break;
      reply({ requests, view, visibility });
    } catch (error) { reply({ error: error.message }); }
  }
} finally {
  await browser.close();
}
