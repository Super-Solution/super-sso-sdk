// @vitest-environment node
import assert from "node:assert/strict";
import { test } from "vitest";

import { createNativeClient } from "../src/native.js";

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

test("the native client keeps its session in pieces in the secure store", async () => {
  const fake = issuer();
  const vault = new Map();
  const SecureStore = {
    getItemAsync: async (k) => vault.get(k) ?? null,
    setItemAsync: async (k, v) => {
      assert.match(k, /^[A-Za-z0-9._-]+$/);
      assert.ok(v.length <= 1800);
      vault.set(k, v);
    },
    deleteItemAsync: async (k) => vault.delete(k),
  };
  const WebBrowser = {
    async openAuthSessionAsync(url) {
      const address = new URL(url);
      if (address.pathname.endsWith("/logout")) return { type: "success" };
      fake.state.nonce = address.searchParams.get("nonce");
      return { type: "success", url: `myapp://callback?code=c&state=${address.searchParams.get("state")}` };
    },
  };
  const client = createNativeClient({
    issuer: ISSUER,
    clientId: "app",
    redirectUri: "myapp://callback",
    WebBrowser,
    SecureStore,
    fetch: fake.fetch,
  });
  assert.equal((await client.signIn()).id, "u1");
  assert.equal(await client.getAccessToken(), "access-1");
  await client.signOut();
  assert.equal(vault.size, 0);
});
