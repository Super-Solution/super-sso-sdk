// @vitest-environment node
import assert from "node:assert/strict";
import { onTestFinished, test, vi } from "vitest";

import { readFile } from "node:fs/promises";
import { toBase64Url } from "../src/encoding.js";
import { createVerifier, has, hashAction, mlDsa65With } from "../src/index.js";
import { API, issuer, ISSUER } from "./issuer.js";

test("the verifier accepts access tokens and nothing else", async () => {
  const { sign, fetchImpl } = await issuer();
  const verifier = createVerifier({ issuer: ISSUER, audience: API, fetch: fetchImpl });
  const check = async (token) => verifier.verifyHeader(`Bearer ${token}`);

  const delegated = await check(
    await sign(
      {
        sub: "u1",
        aud: API,
        typ: "delegated",
        scope: "docs.read docs.write",
        client_id: "agent",
        act: { sub: "agent" },
        delegation_id: "d1",
        resource_ids: ["doc-1"],
      },
      "at+jwt",
    ),
  );
  assert.deepEqual(delegated.token, {
    sub: "u1",
    scopes: ["docs.read", "docs.write"],
    clientId: "agent",
    actor: "agent",
    delegationId: "d1",
    resourceIds: ["doc-1"],
  });

  const machine = await sign(
    { sub: "worker", client_id: "worker", aud: API, typ: "machine", scope: "docs.read" },
    "at+jwt",
  );
  assert.deepEqual(await verifier.verifyMachine(machine), { clientId: "worker", scopes: ["docs.read"], agent: false });
  assert.equal((await check(machine)).error, "not_an_access_token");
  await assert.rejects(verifier.verifyMachine(await sign({ sub: "u1", aud: API, typ: "access" })));

  const refused = async (claims, typ) => (await check(await sign(claims, typ))).error;
  const access = { sub: "u1", aud: API, typ: "access" };
  assert.equal(await refused({ sub: "u1", aud: API }), "not_an_access_token");
  assert.equal(await refused({ ...access, aud: "https://other.test" }), "wrong_audience");
  assert.equal(await refused({ ...access, iss: "https://evil.test" }), "wrong_issuer");
  assert.equal(await refused({ ...access, exp: 1 }), "token_expired");
  assert.equal(await refused({ ...access, cnf: { jkt: "x" } }), "proof_of_possession_required");

  const [head, body] = (await sign(access)).split(".");
  assert.equal((await check(`${head}.${body}.AAAA`)).error, "bad_signature");
  assert.equal((await verifier.verifyHeader(undefined)).error, "missing_token");
});

test("a key the issuer withdrew stops being accepted, an outage does not sign everybody out", async () => {
  const { sign, fetchImpl, state } = await issuer();
  vi.useFakeTimers({ toFake: ["Date"], now: Date.now() });
  onTestFinished(() => void vi.useRealTimers());
  const minutes = (count: number) => vi.setSystemTime(Date.now() + count * 60_000);
  const verifier = createVerifier({ issuer: ISSUER, audience: API, fetch: fetchImpl });
  const check = async () => {
    const token = await sign({ sub: "u1", aud: API, typ: "access" });
    return verifier.verifyHeader(`Bearer ${token}`);
  };
  await Promise.all([check(), check(), check()]);
  assert.equal(state.keyReads, 1);
  minutes(6);
  assert.equal((await check()).ok, true);
  assert.equal(state.keyReads, 2);

  state.down = true;
  minutes(30);
  assert.equal((await check()).ok, true);
  minutes(31);
  await assert.rejects(check(), /could not be read for an hour/);

  state.down = false;
  state.kid = "k2";
  minutes(2);
  assert.equal((await check()).ok, false);
});

test("tokens signed in a hardware module (ES256) are accepted", async () => {
  const curve = { name: "ECDSA", namedCurve: "P-256" };
  const pair = await crypto.subtle.generateKey(curve, true, ["sign", "verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const encode = (value) => toBase64Url(new TextEncoder().encode(JSON.stringify(value)));
  const { fetchImpl } = await issuer();
  const fetch = async (url, options) =>
    url.endsWith("/jwks")
      ? Response.json({ keys: [{ kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, alg: "ES256", kid: "e1", use: "sig" }] })
      : fetchImpl(url, options);
  const input = `${encode({ alg: "ES256", typ: "at+jwt", kid: "e1" })}.${encode({
    iss: ISSUER,
    exp: Math.floor(Date.now() / 1000) + 600,
    sub: "u1",
    aud: API,
    typ: "access",
  })}`;
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    pair.privateKey,
    new TextEncoder().encode(input),
  );
  const verifier = createVerifier({ issuer: ISSUER, audience: API, fetch });
  const good = await verifier.verifyHeader(`Bearer ${input}.${toBase64Url(signature)}`);
  assert.equal(good.ok, true);
  assert.equal(good.token.sub, "u1");
  const changed = toBase64Url(new Uint8Array(signature).map((byte, i) => (i === 0 ? byte ^ 1 : byte)));
  assert.equal((await verifier.verifyHeader(`Bearer ${input}.${changed}`)).ok, false);
});

test("post-quantum tokens are checked by the runtime or by a function you bring", async () => {
  const { sign, fetchImpl, state } = await issuer();
  const vector = JSON.parse(
    await readFile(new URL("../../../conformance/ml-dsa-65.v1.json", import.meta.url), "utf8"),
  );
  const kid = "k1.ml-dsa-65";
  state.otherKeys = [{ ...vector.jwk, kid }, { kty: "FUTURE", kid: "k9" }];
  const options = { issuer: ISSUER, audience: API, fetch: fetchImpl };
  const check = async (token, algorithms) =>
    createVerifier({ ...options, algorithms }).verifyHeader(`Bearer ${token}`);

  // Node.js has ML-DSA since 24.7. Without it only that key is out of use.
  const native = await crypto.subtle
    .importKey("jwk", vector.jwk, { name: "ML-DSA-65" }, false, ["verify"])
    .then(() => true, () => false);
  const checked = await check(vector.token);
  if (native) assert.equal(checked.token.sub, "u1");
  else assert.deepEqual(checked, { ok: false, error: "unsupported_key" });
  assert.equal((await check(await sign({ sub: "u1", aud: API, typ: "access" }))).ok, true);
  if (native) {
    const [header, , signature] = vector.token.split(".");
    const [, claims] = (await sign({ sub: "admin", aud: API, typ: "access" })).split(".");
    assert.equal((await check([header, claims, signature].join("."))).error, "bad_signature");
  }

  const seen = [];
  const library = mlDsa65With((...given) => {
    seen.push(given.map((bytes) => bytes.length));
    return true;
  });
  assert.equal((await check(vector.token, [library])).token.sub, "u1");
  assert.deepEqual(seen, [[1952, 3309, vector.token.lastIndexOf(".")]]);
  assert.equal((await check(vector.token, [mlDsa65With(() => false)])).error, "bad_signature");

  // A token cannot pick another algorithm than its key's.
  const encode = (value) => toBase64Url(new TextEncoder().encode(JSON.stringify(value)));
  const [, claims, signature] = vector.token.split(".");
  const swapped = [encode({ alg: "EdDSA", typ: "JWT", kid }), claims, signature].join(".");
  assert.equal((await check(swapped, [library])).error, "unsupported_token");
});

test("an action hashes the same as on the server", async () => {
  const file = new URL("../../../conformance/action-hash.v1.json", import.meta.url);
  const vectors = JSON.parse(await readFile(file, "utf8"));
  assert.ok(vectors.length > 0);
  for (const { action, hash } of vectors) assert.equal(await hashAction(action), hash);
  for (const bad of [1.5, null, ["a"], 2 ** 53, "\ud800"]) {
    await assert.rejects(hashAction({ name: "a", params: { v: bad } }), TypeError);
  }
});

test("a plan or feature is only had when the token says so", () => {
  const token = { billing: { plan: "pro", features: ["export"] } };
  assert.equal(has(token, { plan: "pro" }), true);
  assert.equal(has(token, { feature: "export" }), true);
  assert.equal(has(token, { plan: "pro", feature: "sso" }), false);
  assert.equal(has(token, { feature: "export", org: true }), false);
  assert.equal(has(token, {}), false);
  assert.equal(has({}, { plan: "pro" }), false);
});
