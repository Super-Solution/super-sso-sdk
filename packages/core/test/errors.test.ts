// @vitest-environment node
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { test } from "vitest";

import { TokenError, errorBody } from "../src/index.js";

const packages = new URL("../../", import.meta.url);
const sources = readdirSync(packages, { recursive: true, encoding: "utf8" }).filter(
  (file) => /(^|\/)src\/.*\.ts$/.test(file) && !file.includes("node_modules"),
);
const unknown = errorBody("no_such_code").hint;

test("every code the SDK raises says what to do next", () => {
  const codes = new Set<string>();
  for (const file of sources) {
    const text = readFileSync(new URL(file, packages), "utf8");
    for (const [, code] of text.matchAll(/(?:TokenError|SignInError|refuse|errorBody)\("([a-z_]+)"/g)) codes.add(code!);
  }
  assert.ok(codes.size > 15, [...codes].join(" "));
  for (const code of codes) assert.notEqual(errorBody(code).hint, unknown, code);
});

test("a token error carries its hint", () => {
  const error = new TokenError("token_expired");
  assert.equal(error.code, "token_expired");
  assert.match(error.message, /^token_expired: /);
  assert.equal(error.hint, errorBody("token_expired").hint);
});
