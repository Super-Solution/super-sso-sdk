// @vitest-environment node
import assert from "node:assert/strict";
import { test } from "vitest";

import { API, issuer, ISSUER } from "../../../core/test/issuer.js";
import { createVerifier } from "../../../core/src/index.js";
import { safeReturnTo, superSSOAuth } from "../src/index.js";

const cookiesOf = (response: Response) =>
  response.headers
    .getSetCookie()
    .filter((c) => !c.includes("Max-Age=0"))
    .map((c) => c.split(";")[0])
    .join("; ");

test("a session too long for one cookie is kept in several", async () => {
  const { fetchImpl, state } = await issuer();
  const options = {
    issuer: ISSUER,
    clientId: "app",
    cookieSecret: "x".repeat(32),
    baseUrl: "https://app.example.test",
    fetch: fetchImpl,
  };
  const auth = superSSOAuth(options);
  const at = (path, cookie = "") =>
    auth.handler(new Request(`https://app.example.test/api/auth/${path}`, { headers: { cookie } }));
  const signIn = async (before) => {
    const login = await at("login");
    const { searchParams } = new URL(login.headers.get("location"));
    state.idClaims = { nonce: searchParams.get("nonce") };
    const cookie = [before, cookiesOf(login)].filter(Boolean).join("; ");
    return at(`callback?code=c&state=${searchParams.get("state")}`, cookie);
  };
  const names = (response, kept) =>
    response.headers
      .getSetCookie()
      .filter((c) => c.startsWith("super_sso_session") && kept !== c.includes("Max-Age=0"))
      .map((c) => c.split("=")[0]);

  // As long as a token with a post-quantum signature.
  state.accessClaims = { public_metadata: { filler: "x".repeat(5200) } };
  const long = await signIn("");
  assert.deepEqual(names(long, true), [
    "super_sso_session",
    "super_sso_session.1",
    "super_sso_session.2",
  ]);
  for (const cookie of long.headers.getSetCookie()) assert.ok(cookie.length < 4096);
  const cookie = cookiesOf(long);
  const session = await auth.getSession(new Headers({ cookie }));
  assert.equal(session.user.publicMetadata.filler.length, 5200);

  // A shorter session leaves nothing of the longer one behind.
  state.accessClaims = {};
  const short = await signIn(cookie);
  assert.deepEqual(names(short, true), ["super_sso_session"]);
  assert.deepEqual(names(short, false), ["super_sso_session.1", "super_sso_session.2"]);
  assert.equal(names(await at("logout", cookie), false).length, 3);
});

test("sign-in runs PKCE and keeps the session in an encrypted cookie", async () => {
  const { fetchImpl, state } = await issuer();
  const auth = superSSOAuth({
    issuer: ISSUER,
    clientId: "app",
    clientSecret: "s3cret",
    cookieSecret: "c".repeat(32),
    baseUrl: "http://localhost:3000",
    fetch: fetchImpl,
  });
  const call = (path, cookie = "") =>
    auth.handler(new Request(`http://localhost:3000${path}`, { headers: { cookie } }));

  const login = await call("/api/auth/login?returnTo=/dashboard");
  const target = new URL(login.headers.get("location"));
  assert.equal(target.origin + target.pathname, `${ISSUER}/authorize`);
  assert.equal(target.searchParams.get("code_challenge_method"), "S256");
  assert.equal(target.searchParams.get("redirect_uri"), "http://localhost:3000/api/auth/callback");
  const flow = cookiesOf(login);

  const forged = await call("/api/auth/callback?code=x&state=wrong", flow);
  assert.equal(forged.status, 400);
  assert.equal(state.forms.length, 0, "no code is redeemed for a forged state");

  state.idClaims = { nonce: target.searchParams.get("nonce") };
  const callback = await call(
    `/api/auth/callback?code=abc&state=${target.searchParams.get("state")}`,
    flow,
  );
  assert.equal(callback.status, 302);
  assert.equal(callback.headers.get("location"), "http://localhost:3000/dashboard");
  assert.equal(state.forms[0].get("client_secret"), "s3cret");
  assert.ok(state.forms[0].get("code_verifier").length >= 43);

  const cookie = cookiesOf(callback);
  assert.ok(!cookie.includes("a@example.test"), "the cookie is encrypted");
  const me = await (await call("/api/auth/me", cookie)).json();
  assert.equal(me.user.email, "a@example.test");
  const session = await auth.getSession(new Headers({ cookie }));
  assert.equal(session.user.id, "u1");
  const tampered = cookie.replace(/super_sso_session=(.)/, (_, c) => `super_sso_session=${c === "A" ? "B" : "A"}`);
  assert.equal(await auth.getSession(new Headers({ cookie: tampered })), null);

  const logout = await call("/api/auth/logout", cookie);
  assert.match(logout.headers.get("location"), /\/logout\?client_id=app&post_logout_redirect_uri=/);
  assert.match(logout.headers.getSetCookie()[0], /Max-Age=0/);
});

test("sign-in never redirects off the site", () => {
  for (const bad of ["https://evil.test", "//evil.test", "/\\evil.test", "/\t/evil.test", null]) {
    assert.equal(safeReturnTo(bad), "/");
  }
  assert.equal(safeReturnTo("/a?b=1"), "/a?b=1");
});

test("the session carries the profile and reads public metadata from the access token", async () => {
  const { sign, fetchImpl, state } = await issuer();
  state.idClaims = { name: "Ada", picture: "https://img.example.test/a.png" };
  state.accessClaims = { public_metadata: { plan: "pro" } };
  const auth = superSSOAuth({
    issuer: ISSUER,
    clientId: "app",
    cookieSecret: "x".repeat(32),
    baseUrl: "https://app.example.test",
    fetch: fetchImpl,
  });
  const login = await auth.handler(new Request("https://app.example.test/api/auth/login"));
  const flow = new URL(login.headers.get("location"));
  state.idClaims.nonce = flow.searchParams.get("nonce");
  const back = await auth.handler(
    new Request(
      `https://app.example.test/api/auth/callback?code=c&state=${flow.searchParams.get("state")}`,
      { headers: { cookie: cookiesOf(login) } },
    ),
  );
  const session = await auth.getSession(new Headers({ cookie: cookiesOf(back) }));
  assert.equal(session.user.name, "Ada");
  assert.deepEqual(session.user.publicMetadata, { plan: "pro" });
  const account = await auth.handler(new Request("https://app.example.test/api/auth/account"));
  assert.equal(account.headers.get("location"), `${ISSUER}/account`);
});

test("the session follows the organization and survives being removed from it", async () => {
  const { sign, fetchImpl, state } = await issuer();
  state.accessClaims = {
    org_id: "org-1",
    org_role: "admin",
    org_permissions: ["org:members:manage"],
    org_groups: ["team-1"],
  };
  const auth = superSSOAuth({
    issuer: ISSUER,
    clientId: "app",
    cookieSecret: "x".repeat(32),
    baseUrl: "https://app.example.test",
    fetch: fetchImpl,
  });
  const call = (path, cookie = "") =>
    auth.handler(new Request(`https://app.example.test${path}`, { headers: { cookie } }));

  const first = await call("/api/auth/login?organization=org-1");
  const asked = new URL(first.headers.get("location"));
  assert.equal(asked.searchParams.get("organization"), "org-1");
  state.idClaims = { nonce: asked.searchParams.get("nonce") };
  const back = await call(
    `/api/auth/callback?code=c&state=${asked.searchParams.get("state")}`,
    cookiesOf(first),
  );
  const cookie = cookiesOf(back);
  const session = await auth.getSession(new Headers({ cookie }));
  assert.deepEqual(session.organization, {
    id: "org-1",
    role: "admin",
    permissions: ["org:members:manage"],
    groups: ["team-1"],
  });

  // A renewal asks for the same organization again.
  const renewal = await call("/api/auth/login", cookie);
  const again = new URL(renewal.headers.get("location"));
  assert.equal(again.searchParams.get("organization"), "org-1");
  // Refused because they were removed: try once more without it.
  const refused = await call(
    `/api/auth/callback?error=access_denied&state=${again.searchParams.get("state")}`,
    cookiesOf(renewal),
  );
  const retry = await call(refused.headers.get("location").replace("https://app.example.test", ""), cookie);
  assert.equal(new URL(retry.headers.get("location")).searchParams.get("organization"), null);

  const verifier = createVerifier({ issuer: ISSUER, audience: API, fetch: fetchImpl });
  const checked = await verifier.verify(
    await sign({ sub: "u1", aud: API, typ: "access", org_id: "org-1", org_role: "member" }),
  );
  assert.equal(checked.orgId, "org-1");
  assert.equal(checked.orgRole, "member");
  assert.deepEqual(checked.orgPermissions, []);
  assert.deepEqual(checked.orgGroups, []);
});
