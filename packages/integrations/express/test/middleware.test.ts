// @vitest-environment node
import assert from "node:assert/strict";
import { test } from "vitest";

import { requireAuth as express } from "../src/index.js";
import { requireAuth as hono } from "../../hono/src/index.js";

test("the middleware lets in only a good token with the scopes asked for", async () => {
  const verifier = {
    verifyHeader: async (header) =>
      header === "Bearer good"
        ? { ok: true, token: { sub: "u1", scopes: ["docs.read"] } }
        : { ok: false, error: "missing_token" },
  };
  const answers = [];
  const res = {
    setHeader() {},
    status(code) {
      return { json: (body) => answers.push([code, body.error.code, typeof body.error.hint]) };
    },
  };
  let passed = 0;
  const next = () => (passed += 1);
  await express({ verifier, scopes: ["docs.read"] })({ headers: { authorization: "Bearer good" } }, res, next);
  await express({ verifier, scopes: ["docs.write"] })({ headers: { authorization: "Bearer good" } }, res, next);
  await express({ verifier })({ headers: {} }, res, next);
  assert.equal(passed, 1);
  assert.deepEqual(answers, [[403, "insufficient_scope", "string"], [401, "missing_token", "string"]]);

  const context = (authorization) => {
    const set = {};
    return { set: (k, v) => (set[k] = v), got: set, header() {}, req: { header: () => authorization }, json: (body, status) => status };
  };
  const good = context("Bearer good");
  await hono({ verifier })(good, async () => {});
  assert.equal(good.got.auth.sub, "u1");
  assert.equal(await hono({ verifier })(context(), async () => {}), 401);
});
