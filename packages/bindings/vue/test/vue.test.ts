import assert from "node:assert/strict";
import { test } from "vitest";

import { createSuperSSO } from "../src/index.js";

test("the Vue plugin signs in from the way back and tells the router", async () => {
  const went: string[] = [];
  let listener: (user: unknown) => void = () => {};
  const client: any = {
    issuer: "https://id.example.test",
    subscribe: (f: typeof listener) => (listener = f),
    handleRedirect: async () => ({ returnTo: "/inbox" }),
    getUser: async () => ({ id: "u1" }),
    getAccessToken: async () => "t",
    signIn() {},
    signOut() {},
  };
  const sso = createSuperSSO({ client, onRedirect: (to) => went.push(to) });
  await sso.ready;
  assert.equal(sso.state.user?.id, "u1");
  assert.equal(sso.state.loading, false);
  assert.deepEqual(went, ["/inbox"]);
  assert.equal(await sso.getAccessToken(), "t");
  listener(null);
  assert.equal(sso.state.user, null);
});
