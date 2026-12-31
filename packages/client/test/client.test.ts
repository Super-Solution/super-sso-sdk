// @vitest-environment node
import assert from "node:assert/strict";
import { test } from "vitest";

import { createAuthClient, createBrowserClient, parseQuery } from "../src/index.js";

const ISSUER = "https://id.example.test/p/demo";
const base64url = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");

/** A stand-in issuer whose refresh tokens work once. */
function issuer() {
  const state = { forms: [], nonce: "", spent: new Set(), issued: 0, expiresIn: 600 };
  async function fetch(url, options) {
    if (url.endsWith("/.well-known/openid-configuration")) {
      return Response.json({
        issuer: ISSUER,
        authorization_endpoint: `${ISSUER}/authorize`,
        token_endpoint: `${ISSUER}/token`,
        revocation_endpoint: `${ISSUER}/revoke`,
        end_session_endpoint: `${ISSUER}/logout`,
      });
    }
    const form = new URLSearchParams(options.body);
    state.forms.push(form);
    if (url.endsWith("/revoke")) return new Response(null);
    if (form.get("grant_type") === "refresh_token") {
      const token = form.get("refresh_token");
      if (state.spent.has(token)) return Response.json({ error: "invalid_grant" }, { status: 400 });
      state.spent.add(token);
    }
    state.issued += 1;
    const claims = { iss: ISSUER, aud: "app", sub: "u1", email: "林@example.test", name: "林", nonce: state.nonce };
    return Response.json({
      access_token: `access-${state.issued}`,
      refresh_token: `refresh-${state.issued}`,
      id_token: `x.${base64url(claims)}.y`,
      expires_in: state.expiresIn,
    });
  }
  return { fetch, state };
}

function memory() {
  const map = new Map();
  return {
    map,
    get: (k) => map.get(k) ?? null,
    set: (k, v) => map.set(k, v),
    remove: (k) => map.delete(k),
  };
}

async function signedIn(fake, storage = memory()) {
  const client = createAuthClient({
    issuer: ISSUER,
    clientId: "app",
    redirectUri: "myapp://callback",
    storage,
    fetch: fake.fetch,
  });
  const address = new URL(await client.authorizationUrl({ returnTo: "/a" }));
  fake.state.nonce = address.searchParams.get("nonce");
  assert.equal(address.searchParams.get("code_challenge_method"), "S256");
  const state = address.searchParams.get("state");
  await assert.rejects(client.completeSignIn("myapp://callback?code=c&state=other"), { code: "invalid_state" });
  const done = await client.completeSignIn(`myapp://callback?code=c&state=${state}`);
  return { client, done, storage };
}

test("a public client signs in and spends each refresh token once", async () => {
  const fake = issuer();
  const { client, done } = await signedIn(fake);
  assert.equal(done.returnTo, "/a");
  assert.equal(done.user.name, "林");
  assert.equal(done.user.email, "林@example.test");
  assert.equal(fake.state.forms[0].get("client_secret"), null);
  assert.equal(await client.getAccessToken(), "access-1");

  fake.state.expiresIn = 1;
  const second = await signedIn(fake);
  const answers = await Promise.all([second.client.getAccessToken(), second.client.getAccessToken()]);
  assert.equal(answers[0], answers[1]);
  assert.equal(fake.state.forms.filter((f) => f.get("grant_type") === "refresh_token").length, 1);
});

test("a refused refresh token ends the session, and signing out revokes it", async () => {
  const fake = issuer();
  fake.state.expiresIn = 1;
  const { client } = await signedIn(fake);
  const seen = [];
  client.subscribe((user) => seen.push(user));
  fake.state.spent.add("refresh-1");
  assert.equal(await client.getAccessToken(), null);
  assert.equal(await client.getUser(), null);
  assert.deepEqual(seen, [null]);

  const again = await signedIn(fake);
  const logout = await again.client.signOut({ returnTo: "myapp://callback" });
  assert.ok(logout.startsWith(`${ISSUER}/logout?client_id=app`));
  assert.equal(fake.state.forms.at(-1).get("token"), "refresh-2");
  assert.deepEqual(parseQuery("x://y?a=1+2&b=%2F#z"), { a: "1 2", b: "/" });
});

test("the browser client returns to a page on this site only", async () => {
  const fake = issuer();
  const storage = memory();
  const went = [];
  globalThis.location = {
    origin: "https://app.test",
    pathname: "/",
    search: "",
    href: "https://app.test/",
    assign: (to) => went.push(to),
  };
  globalThis.history = { replaceState: (_state, _title, to) => went.push(to) };
  try {
    const client = createBrowserClient({ issuer: ISSUER, clientId: "app", storage, fetch: fake.fetch });
    assert.equal(await client.handleRedirect(), null);
    await client.signIn({ returnTo: "//evil.test" });
    const address = new URL(went.pop());
    assert.equal(address.searchParams.get("redirect_uri"), "https://app.test/callback");
    fake.state.nonce = address.searchParams.get("nonce");
    Object.assign(globalThis.location, {
      pathname: "/callback",
      href: `https://app.test/callback?code=c&state=${address.searchParams.get("state")}`,
    });
    const back = await client.handleRedirect();
    assert.equal(back.returnTo, "/");
    assert.equal(went.pop(), "/");
  } finally {
    delete globalThis.location;
    delete globalThis.history;
  }
});
