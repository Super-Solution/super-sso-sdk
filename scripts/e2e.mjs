// Every example and the CLI, in a real browser, against a real Super SSO.
//
//   SUPER_SSO_BIN=/path/to/super-sso pnpm test:e2e
//
// For maintainers: it needs a build of the server, which it starts on port 8080
// with an empty database and development settings. Run `pnpm build` and
// `pnpm -r --filter "./examples/*" build` first. Nothing else may hold ports
// 3000-3002 or 8080.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chromium } from "playwright";

const root = new URL("..", import.meta.url).pathname;
const SSO = "http://localhost:8080";
const APP = "http://localhost:3000";
const DEVELOPER = { email: "dev@example.com", password: `e2e-${randomBytes(9).toString("base64url")}` };
/** The person who signs in to the example apps; made by the CLI. */
let visitor;
const binary = process.env.SUPER_SSO_BIN;
if (!binary) {
  console.error("Set SUPER_SSO_BIN to a super-sso server binary.");
  process.exit(2);
}

const children = [];
let serverLog = "";
const data = mkdtempSync(join(tmpdir(), "super-sso-e2e-"));

function run(command, args, { cwd = root, env = {}, onData } = {}) {
  const child = spawn(command, args, { cwd, env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"] });
  for (const stream of [child.stdout, child.stderr]) stream.on("data", (chunk) => onData?.(String(chunk)));
  children.push(child);
  return child;
}

async function stop(child) {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const gone = new Promise((done) => child.once("exit", done));
  child.kill();
  await gone;
}

async function answers(url) {
  for (let i = 0; i < 100; i += 1) {
    try {
      await fetch(url, { redirect: "manual" });
      return;
    } catch {
      await new Promise((done) => setTimeout(done, 100));
    }
  }
  throw new Error(`nothing answered at ${url}`);
}

const busy = async (url) => fetch(url).then(() => true, () => false);

/** Give an address and password if the page asks for them. */
async function password(page, who) {
  await page.fill("#email", who.email);
  await page.fill("#password", who.password);
  await page.click('form[action$="/login"] button[type="submit"]');
}

/** Wait to be signed in, going through the hosted page if it shows. */
async function signedIn(page) {
  const who = page.locator("#who", { hasText: visitor.email });
  const asked = page.locator("#password");
  await who.or(asked).first().waitFor();
  if (await asked.isVisible()) {
    await password(page, visitor);
    await who.waitFor();
  }
}

async function cycle(page, { signOut }) {
  await page.goto(APP);
  await page.getByText("Sign in", { exact: true }).click();
  await signedIn(page);
  await signOut(page);
  // The issuer may ask to confirm before it ends its own session.
  const out = page.getByText("Sign in", { exact: true });
  const confirm = page.locator('form button[type="submit"]');
  await out.or(confirm).first().waitFor();
  if (await confirm.first().isVisible()) {
    await confirm.first().click();
    await out.waitFor();
  }
}

const fromMenu = async (page) => {
  const menu = page.locator("details.sso-menu").filter({ hasText: "Sign out" });
  await menu.locator("summary").click();
  await menu.getByText("Sign out", { exact: true }).click();
};

const readEnv = (file) =>
  Object.fromEntries(
    readFileSync(file, "utf8")
      .split("\n")
      .map((line) => line.match(/^([A-Z_]+)=(.*)$/))
      .filter(Boolean)
      .map(([, key, value]) => [key, value.replace(/^"(.*)"$/, "$1")]),
  );

let browser;
try {
  for (const url of [SSO, APP]) assert.ok(!(await busy(url)), `something is already listening at ${url}`);
  run(binary, [], {
    cwd: data,
    env: {
      DATABASE_URL: `sqlite:${join(data, "sso.db")}`,
      SSO_CACHE_URL: "memory:",
      SSO_ISSUER: SSO,
      SSO_BIND_ADDR: "127.0.0.1:8080",
      SSO_VAULT_DEV_KEY: randomBytes(32).toString("base64"),
      SSO_ENV: "development",
      RUST_LOG: "warn",
    },
    onData: (text) => (serverLog += text),
  });
  await answers(`${SSO}/healthz`);

  const registered = await fetch(`${SSO}/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(DEVELOPER),
  });
  assert.ok(registered.ok, `register: ${registered.status}`);

  browser = await chromium.launch();

  // A developer needs a proven address: follow the mail that a development
  // server writes to its log.
  let link;
  for (let i = 0; i < 50 && !link; i += 1) {
    link = serverLog.match(/http:\/\/localhost:8080\/verify-email\?token=[A-Za-z0-9_-]+/)?.[0];
    if (!link) await new Promise((done) => setTimeout(done, 100));
  }
  assert.ok(link, "no verification mail in the server log");

  // Everything a developer does from here on goes through the CLI.
  const home = join(data, "home");
  const cli = async (...args) => {
    let out = "";
    let errors = "";
    const child = spawn("node", [join(root, "packages/cli/src/main.js"), ...args, "--url", SSO, "--json"], {
      cwd: data,
      env: { ...process.env, SUPER_SSO_HOME: home },
    });
    child.stdout.on("data", (chunk) => (out += chunk));
    child.stderr.on("data", (chunk) => (errors += chunk));
    const code = await new Promise((done) => child.once("exit", done));
    assert.equal(code, 0, `super-sso ${args.join(" ")}: ${out}${errors}`);
    return JSON.parse(out);
  };

  {
    const page = await browser.newPage();
    await page.goto(link);
    // It asks for the password of somebody not signed in yet.
    const theirs = page.locator('input[type="password"]');
    if (await theirs.count()) await theirs.fill(DEVELOPER.password);
    await page.locator('button[type="submit"]').first().click();
    await page.waitForLoadState();

    const pending = await cli("login", "--start");
    await page.goto(pending.verification_uri);
    if (await page.locator("#password").isVisible()) await password(page, DEVELOPER);
    await page.locator('button[value="approve"]').click();
    await page.getByText("Allowed").first().waitFor();
    await page.context().close();
    await cli("login", "--finish");
    console.log("ok cli: device sign-in approved in the browser");
  }

  const spaFile = join(data, "spa.env");
  const serverFile = join(data, "server.env");
  await cli("init", "--public", "--name", "e2e-spa", "--redirect", `${APP}/callback`, "--write-env", spaFile);
  await cli("init", "--name", "e2e-server", "--redirect", `${APP}/api/auth/callback`, "--write-env", serverFile);
  const settings = readEnv(spaFile);
  // The new project has its own users; this one signs up with it.
  visitor = { email: "visitor@example.com", password: DEVELOPER.password };
  {
    const page = await browser.newPage();
    await page.goto(`${settings.SUPER_SSO_ISSUER}/register`);
    await page.locator('input[type="email"]').first().fill(visitor.email);
    for (const field of await page.locator('input[type="password"]').all()) await field.fill(visitor.password);
    await page.locator('button[type="submit"]').first().click();
    await page.waitForLoadState();
    await page.context().close();
  }
  console.log("ok cli: project and two apps");

  // An organization for the switcher to offer.
  {
    const credentials = JSON.parse(readFileSync(join(home, "credentials.json"), "utf8"));
    const platform = async (path, body) => {
      const response = await fetch(`${SSO}/platform/v1${path}`, {
        method: body ? "POST" : "GET",
        headers: {
          authorization: `Bearer ${credentials.services[SSO].access_token}`,
          "content-type": "application/json",
        },
        ...(body ? { body: JSON.stringify(body) } : {}),
      });
      assert.ok(response.ok, `${path}: ${response.status} ${await response.clone().text()}`);
      return response.json();
    };
    const { projects } = await platform("/projects");
    const environment = projects.find((p) => p.id === settings.SUPER_SSO_PROJECT_ID).environments[0].id;
    const { users } = await platform(`/environments/${environment}/users`);
    const owner = users.find((u) => u.email === visitor.email).id;
    await platform(`/environments/${environment}/organizations`, { name: "Example Co", owner_user_id: owner });
  }

  const spaEnv = {
    SUPER_SSO_ISSUER: settings.SUPER_SSO_ISSUER,
    SUPER_SSO_CLIENT_ID: settings.SUPER_SSO_CLIENT_ID,
  };
  let token;
  for (const name of ["web", "react", "vue", "svelte", "solid"]) {
    const app = join(root, "examples", name);
    // The settings are built into the page.
    const build = run("node", [join(app, "node_modules/vite/bin/vite.js"), "build"], { cwd: app, env: spaEnv });
    assert.equal(await new Promise((done) => build.once("exit", done)), 0, `${name}: build failed`);
    const preview = run("node", [join(app, "node_modules/vite/bin/vite.js"), "preview"], { cwd: app, env: spaEnv });
    await answers(APP);
    const context = await browser.newContext();
    const page = await context.newPage();
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));

    await cycle(page, { signOut: fromMenu });

    // Sign in again and use what a signed-in app can do.
    await page.getByText("Sign in", { exact: true }).click();
    await signedIn(page);
    // The session survives a reload.
    await page.reload();
    await page.locator("#who", { hasText: visitor.email }).waitFor();
    const switcher = page.locator("details.sso-menu").filter({ hasText: "Manage organizations" });
    await switcher.locator("summary").click();
    await switcher.locator(".sso-menu-items").getByText("Example Co").click();
    await page.locator("details.sso-menu summary", { hasText: "Example Co" }).waitFor();
    token = await page.evaluate(
      (key) => JSON.parse(localStorage.getItem(key)).accessToken,
      `super-sso.session.${settings.SUPER_SSO_CLIENT_ID}`,
    );

    assert.deepEqual(errors, [], `${name}: errors in the page`);
    await context.close();
    await stop(preview);
    console.log(`ok ${name}: sign in, sign out, reload, switch organization`);
  }

  const node = (name, env) => run("node", ["dist/main.js"], { cwd: join(root, "examples", name), env });
  {
    const server = node("server", readEnv(serverFile));
    await answers(APP);
    const context = await browser.newContext();
    await cycle(await context.newPage(), { signOut: (page) => page.getByText("Sign out").click() });
    await context.close();
    await stop(server);
    console.log("ok server: sign in and out with an encrypted cookie");
  }

  {
    const api = node("api", spaEnv);
    await answers("http://localhost:3001/api/me");
    assert.equal((await fetch("http://localhost:3001/api/me")).status, 401);
    const good = await fetch("http://localhost:3001/api/me", { headers: { authorization: `Bearer ${token}` } });
    assert.equal(good.status, 200);
    assert.equal((await good.json()).email, visitor.email);
    await stop(api);
    console.log("ok api: refuses no token, accepts the app's token");
  }

  {
    const mcp = node("mcp", spaEnv);
    await answers("http://localhost:3002/mcp");
    const refused = await fetch("http://localhost:3002/mcp", { headers: { authorization: `Bearer ${token}` } });
    assert.equal(refused.status, 401, "a token made for another audience must not get in");
    const where = refused.headers.get("www-authenticate").match(/resource_metadata="([^"]+)"/)[1];
    assert.deepEqual((await (await fetch(where)).json()).authorization_servers, [spaEnv.SUPER_SSO_ISSUER]);
    await stop(mcp);
    console.log("ok mcp: says where to sign in, refuses a token for another audience");
  }
} catch (error) {
  console.error(error.message);
  console.error(
    serverLog
      .split("\n")
      .filter((line) => /ERROR|WARN/.test(line) && !/NOT SENT/.test(line))
      .slice(-8)
      .join("\n"),
  );
  process.exitCode = 1;
} finally {
  await browser?.close();
  await Promise.all(children.map(stop));
  rmSync(data, { recursive: true, force: true });
}
