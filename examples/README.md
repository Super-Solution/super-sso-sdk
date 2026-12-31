# Examples

| Folder | Shows | Port |
|---|---|---|
| `react`, `vue`, `svelte`, `solid`, `web` | a single-page app | 3000 |
| `server` | an app that keeps the tokens on its server | 3000 |
| `api` | your own API checking the token | 3001 |
| `mcp` | the front door of an MCP server | 3002 |
| `react-native` | the screen of an Expo app (type checked only) | |

From the repository root, `pnpm install && pnpm build`. Then, in an example's
folder:

```sh
# single-page apps
super-sso init --public --redirect http://localhost:3000/callback
pnpm dev

# server
super-sso init
pnpm build && pnpm start
```

`api` and `mcp` need `SUPER_SSO_ISSUER` in `.env.local` (and `api` the
`SUPER_SSO_CLIENT_ID` of the app whose tokens it accepts): copy the lines from
the app you set up, then `pnpm build && pnpm start`.

`super-sso` is `packages/cli`: run `node ../../packages/cli/src/main.js` until it
is on npm.
