// @vitest-environment node
import assert from "node:assert/strict";
import { test } from "vitest";

import { createVerifier, principalOf } from "../src/index.js";
import { API, issuer, ISSUER } from "./issuer.js";

test("a token names who is asking, what they may do and what they share", async () => {
  const { sign, fetchImpl } = await issuer();
  const verifier = createVerifier({ issuer: ISSUER, audience: API, fetch: fetchImpl });
  const token = await verifier.verify(
    await sign({
      sub: "u1",
      aud: API,
      typ: "access",
      org_id: "o1",
      org_role: "member",
      org_permissions: ["deploy"],
      org_groups: ["t1", "t2"],
    }),
  );
  assert.deepEqual(principalOf(token), {
    owner: "u1",
    permissions: ["deploy"],
    spaces: ["org:o1", "group:t1", "group:t2"],
  });
});

test("a server session reads the same", () => {
  assert.deepEqual(
    principalOf({ user: { id: "u1" }, organization: { id: "o1", permissions: ["deploy"], groups: ["t1"] } }),
    { owner: "u1", permissions: ["deploy"], spaces: ["org:o1", "group:t1"] },
  );
  assert.deepEqual(principalOf({ user: { id: "u1" }, organization: null }), {
    owner: "u1",
    permissions: [],
    spaces: [],
  });
});

test("nothing is granted to a token that names no person, or only part of one", () => {
  assert.throws(() => principalOf({ sub: "" }), { code: "no_subject" });
  assert.throws(() => principalOf({ sub: "u1", delegationId: "d1" }), { code: "delegated_token" });
});
