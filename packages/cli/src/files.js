// The two kinds of file the CLI writes: its own credentials, and the app's
// environment file. Secrets go into these and are never printed.
import { execFileSync } from "node:child_process";
import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";

const home = () => process.env.SUPER_SSO_HOME || join(homedir(), ".super-sso");
const credentialsFile = () => join(home(), "credentials.json");

export function readCredentials() {
  try {
    return JSON.parse(readFileSync(credentialsFile(), "utf8"));
  } catch (error) {
    if (error.code === "ENOENT") return { services: {} };
    throw error;
  }
}

export function writeCredentials(value) {
  mkdirSync(home(), { recursive: true, mode: 0o700 });
  // Replace in one step: a half-written file would lose a rotated refresh token.
  const next = `${credentialsFile()}.new`;
  writeFileSync(next, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 });
  renameSync(next, credentialsFile());
}

export function readEnvFile(file) {
  const values = {};
  if (!existsSync(file)) return values;
  for (const line of readFileSync(file, "utf8").split(/\r?\n/)) {
    const match = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/.exec(line);
    if (!match) continue;
    const raw = match[2];
    values[match[1]] = /^(["']).*\1$/.test(raw) ? raw.slice(1, -1).replaceAll("\\$", "$") : raw;
  }
  return values;
}

function quoted(value) {
  const text = String(value);
  if (/[\r\n"]/.test(text)) throw new Error("super-sso: that value cannot be written to an env file");
  if (/^[A-Za-z0-9_.:/@+=-]*$/.test(text)) return text;
  // `$` would otherwise be expanded as a reference to another variable.
  return `"${text.replaceAll("$", "\\$")}"`;
}

/** Set variables, keeping every other line of the file as it was. */
export function writeEnvFile(file, values) {
  const existed = existsSync(file);
  const lines = existed ? readFileSync(file, "utf8").split("\n") : [];
  if (lines.at(-1) === "") lines.pop();
  for (const [key, value] of Object.entries(values)) {
    const line = `${key}=${quoted(value)}`;
    const at = lines.findIndex((l) => new RegExp(`^\\s*(?:export\\s+)?${key}\\s*=`).test(l));
    if (at < 0) lines.push(line);
    else lines[at] = line;
  }
  writeFileSync(file, `${lines.join("\n")}\n`, { mode: 0o600 });
  ignoreInGit(file);
}

/** A file with secrets in it must not be one `git add` away from publication. */
function ignoreInGit(file) {
  const directory = dirname(resolve(file));
  try {
    execFileSync("git", ["check-ignore", "-q", basename(file)], { cwd: directory, stdio: "ignore" });
  } catch (error) {
    if (error.status !== 1) return; // not a repository, or no git
    appendFileSync(join(directory, ".gitignore"), `\n${basename(file)}\n`);
  }
}
