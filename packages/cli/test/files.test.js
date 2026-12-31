import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { parsePermission } from "../src/commands.js";
import { readEnvFile, writeEnvFile } from "../src/files.js";

test("an env file keeps its other lines and is kept out of git", () => {
  const directory = mkdtempSync(join(tmpdir(), "super-sso-cli-"));
  execFileSync("git", ["init", "-q"], { cwd: directory });
  const file = join(directory, ".env.local");
  writeFileSync(file, "# mine\nKEEP=1\nSUPER_SSO_CLIENT_ID=old\n");
  writeEnvFile(file, { SUPER_SSO_CLIENT_ID: "new", PASSWORD: "a$b c#d" });
  assert.equal(
    readFileSync(file, "utf8"),
    '# mine\nKEEP=1\nSUPER_SSO_CLIENT_ID=new\nPASSWORD="a\\$b c#d"\n',
  );
  assert.equal(readEnvFile(file).PASSWORD, "a$b c#d");
  assert.match(readFileSync(join(directory, ".gitignore"), "utf8"), /^\.env\.local$/m);
  assert.throws(() => writeEnvFile(file, { X: "a\nB=1" }));

  const fresh = join(directory, "other.env");
  writeEnvFile(fresh, { A: "1" });
  assert.equal(statSync(fresh).mode & 0o777, 0o600);
});

test("permission keys may themselves contain colons", () => {
  assert.deepEqual(parsePermission("docs:read:low:Read: all"), {
    key: "docs:read",
    risk: "low",
    name: "Read: all",
  });
  assert.equal(parsePermission("notes.write").risk, "medium");
});
