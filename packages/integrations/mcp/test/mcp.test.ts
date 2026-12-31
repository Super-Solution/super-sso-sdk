// @vitest-environment node
import assert from "node:assert/strict";
import { test } from "vitest";

import { API, issuer, ISSUER } from "../../../core/test/issuer.js";
import { protectMcp } from "../src/index.js";

test("an MCP server says where to sign in and what is missing", async () => {
  const { sign, fetchImpl } = await issuer();
  const resource = "https://mcp.example.test/mcp";
  const guard = protectMcp({ issuer: ISSUER, resource, scopes: ["notes.read"], fetch: fetchImpl });
  const wellKnown = new Request(
    "https://mcp.example.test/.well-known/oauth-protected-resource/mcp",
  );
  assert.ok(guard.isMetadataRequest(wellKnown));
  assert.deepEqual((await guard.metadata().json()).authorization_servers, [ISSUER]);

  const anonymous = await guard.authenticate(new Request(resource));
  assert.equal(anonymous.response.status, 401);
  assert.match(
    anonymous.response.headers.get("www-authenticate"),
    /resource_metadata="https:\/\/mcp\.example\.test\/\.well-known\/oauth-protected-resource\/mcp"/,
  );
  const token = await sign({ sub: "u1", aud: resource, typ: "access", scope: "notes.read" });
  const allowed = await guard.authenticate(
    new Request(resource, { headers: { authorization: `Bearer ${token}` } }),
  );
  assert.equal(allowed.ok, true);
  assert.equal(guard.needs("notes.write").status, 403);
});
