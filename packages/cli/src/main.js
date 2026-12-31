#!/usr/bin/env node
import { parseArgs } from "node:util";

import { CliError } from "./api.js";
import { commands } from "./commands.js";

const HELP = `super-sso: set up Super SSO

  super-sso login [--read-only]          approve this CLI in your browser
    --start / --finish                the same in two steps, for coding agents
  super-sso init [--redirect URL]        project, app and .env.local in one go
  super-sso projects list|create <name>
  super-sso apps list|rotate-secret <client_id>
  super-sso users list|create <email>    test users (environments with dev_mode)
  super-sso resources list|create        APIs that agents can be given access to
  super-sso webhooks list|create <url>
  super-sso domain set <domain>|verify   your own sign-in domain
  super-sso audit [--since ISO-time]
  super-sso whoami | logout

  --url URL      the Super SSO service (or SUPER_SSO_URL)
  --project ID   which project      --env NAME (see projects list)
  --write-env F  default .env.local --json  machine-readable output

It never prompts, and never prints a secret.`;

const text = { type: "string" };
const many = { type: "string", multiple: true };
const flag = { type: "boolean" };

export async function main(argv) {
  const { values: flags, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      url: text,
      project: text,
      env: text,
      "env-file": text,
      "write-env": text,
      name: text,
      audience: text,
      since: text,
      redirect: many,
      permission: many,
      event: many,
      json: flag,
      yes: flag,
      public: flag,
      start: flag,
      finish: flag,
      "read-only": flag,
      help: flag,
    },
  });
  const [first, second] = positionals;
  const pair = `${first} ${second}`;
  const name = commands[pair] ? pair : first;
  if (flags.help || !first) return { flags, output: { data: { help: HELP }, text: HELP } };
  const command = commands[name];
  if (!command) throw new CliError("usage", `Unknown command "${name}". Run \`super-sso --help\`.`);
  const rest = positionals.slice(name === pair ? 2 : 1);
  return { flags, output: await command(flags, rest) };
}

const wantsJson = process.argv.includes("--json");
main(process.argv.slice(2)).then(
  ({ flags, output }) => {
    console.log(flags.json ? JSON.stringify(output.data) : output.text);
  },
  (error) => {
    const code = error.code ?? "error";
    if (wantsJson) {
      console.log(JSON.stringify({ error: code, message: error.message, docs: error.docs }));
    } else {
      console.error(`${error.message}${error.docs ? `\n${error.docs}` : ""}`);
    }
    process.exitCode = 1;
  },
);
