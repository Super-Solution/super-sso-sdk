# @supersolutions/super-sso-cli

`super-sso`: set up Super SSO from a terminal or a coding agent. Node 20 or newer.

Not on npm yet. From a checkout of this repository:

```sh
node packages/cli/src/main.js
```

```sh
super-sso login            # approve this CLI in your browser
super-sso init             # project, app and .env.local, for an app with a server
super-sso init --public --redirect http://localhost:3000/callback   # single-page app
```

A coding agent whose tool returns only when a command ends uses
`login --start`, shows the link, then `login --finish`.

Run `super-sso` with no arguments for every command. `--json` gives machine
output, `--url` (or `SUPER_SSO_URL`) picks the service, `--write-env` the file.
It never prompts and never prints a secret.
