import assert from "node:assert/strict";
import { test } from "vitest";

import { createBrowserSession, createClientSession, createRouteSession, labelsFor } from "../src/index.js";

const token = (claims: object) => `x.${Buffer.from(JSON.stringify(claims)).toString("base64url")}.y`;

test("a device session reads the organization from the token and lists the others", async () => {
  let listener: (user: any) => void = () => {};
  const asked: string[] = [];
  const session = createClientSession(
    {
      issuer: "https://id.example.test/p/demo",
      getUser: async () => ({ id: "u1", emailVerified: true, organizationId: "o1", organizationRole: "admin" }),
      getAccessToken: async () => token({ org_permissions: ["docs.read"], org_groups: ["g1"] }),
      subscribe: (f) => ((listener = f), () => {}),
      signIn: async () => {},
      signOut: async () => {},
    },
    {
      fetch: (async (url: string) => {
        asked.push(url);
        return Response.json({ organizations: [{ org_id: "o1", name: "Acme", role: "admin" }] });
      }) as typeof fetch,
    },
  );
  assert.equal(session.getState().loading, true);
  await session.start();
  assert.deepEqual(session.getState().organization, { id: "o1", role: "admin", permissions: ["docs.read"], groups: ["g1"] });
  assert.deepEqual(await session.organizations(), [{ id: "o1", name: "Acme", role: "admin" }]);
  assert.deepEqual(asked, ["https://id.example.test/p/demo/userinfo"]);
  assert.equal(session.signInHref(), null);
  listener(null);
  assert.equal(session.getState().user, null);
});

test("an unrenewable token leaves the person with no permissions", async () => {
  const session = createClientSession({
    issuer: "https://id.example.test",
    getUser: async () => ({ id: "u1", emailVerified: true, organizationId: "o1" }),
    getAccessToken: async () => {
      throw new Error("offline");
    },
    subscribe: () => () => {},
    signIn: async () => {},
    signOut: async () => {},
  });
  await session.start();
  assert.deepEqual(session.getState().organization?.permissions, []);
  assert.ok(session.getState().error);
});

test("a server session links to its own routes", () => {
  const session = createRouteSession({ basePath: "/auth" });
  assert.equal(session.signInHref({ returnTo: "/a b" }), "/auth/login?returnTo=%2Fa%20b");
  assert.equal(
    session.signInHref({ organization: "o1" }),
    "/auth/login?organization=o1&returnTo=%2F",
  );
  assert.equal(session.signOutHref(), "/auth/logout");
  assert.equal(session.getAccessToken, undefined);
});

test("words come in English and Traditional Chinese, and any can be replaced", () => {
  assert.equal(labelsFor("zh-TW").signIn, "登入");
  assert.equal(labelsFor("en-US").signIn, "Sign in");
  assert.equal(labelsFor("fr", { signIn: "Connexion" }).signIn, "Connexion");
});

test("a browser session can be built during a server render, where there is no window", () => {
  assert.equal(typeof globalThis.location, "undefined");
  const session = createBrowserSession({ issuer: "https://id.example.test/p/demo", clientId: "demo" });
  assert.equal(session.getState().user, null);
});
