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

## Commands

| Command | What it does |
|---|---|
| `login` | Opens a page where you approve this computer. `--read-only` asks for reading only, `--start` and `--finish` do it in two steps |
| `init` | Makes a project and an app and writes `.env.local` |
| `projects list`, `projects create` | Your projects |
| `apps list`, `apps rotate-secret` | Its apps |
| `users list`, `users create` | Test users, in development environments only |
| `resources list`, `resources create` | APIs that agents can be given access to |
| `webhooks list`, `webhooks create` | Where events are sent |
| `domain set`, `domain verify` | Your own sign-in domain |
| `audit` | What happened, `--since` a time |
| `whoami`, `logout` | Who is signed in, and signing out |

| Option | Meaning |
|---|---|
| `--url` | Which Super SSO, instead of `SUPER_SSO_URL` |
| `--project`, `--env` | Which project and environment |
| `--write-env` | Where to write settings, `.env.local` by default |
| `--json` | Output for a program |

The CLI's own sign-in is kept in `~/.super-sso` (or `SUPER_SSO_HOME`), readable
by you alone. It signs in with the device flow, so what it may do is a delegation
like any other: you see it under connected agents and can take it back there.
