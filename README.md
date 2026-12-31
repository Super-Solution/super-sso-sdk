# Super SSO SDK

[繁體中文](docs/README.zh-TW.md)

Sign-in, organizations and access checks for your app, with
[Super SSO](https://sso.supersolution.io). This repository holds everything an
application installs: browser and server libraries, components for each
framework, a command line tool, and token verification for your API.

The packages are not on npm yet. To use them now, build tarballs from a checkout
and install the ones you need together with the ones they depend on:

```sh
pnpm install && pnpm pack:local          # in this repository
cd ../your-app
npm install ../super-sso-sdk/.packs/*-{core,client,server,react}-0.1.0.tgz
npm install -g ../super-sso-sdk/packages/cli
```

## Start

1. Make a project and an app, in your app's folder:

   ```sh
   super-sso login
   super-sso init --public --redirect http://localhost:3000/callback   # no server of your own
   super-sso init                                                      # or with a server
   ```

   It writes `SUPER_SSO_ISSUER`, `SUPER_SSO_CLIENT_ID` and, for a server,
   `SUPER_SSO_CLIENT_SECRET` and `SUPER_SSO_COOKIE_SECRET` to `.env.local`.

2. Add sign-in. A single-page app:

   ```tsx
   import { createBrowserSession, SignedIn, SignedOut, SignIn, SuperSSOProvider, UserButton } from "@supersolutions/super-sso-react";
   import "@supersolutions/super-sso-react/styles.css";

   const session = createBrowserSession({ issuer, clientId });

   <SuperSSOProvider session={session}>
     <SignedOut><SignIn /></SignedOut>
     <SignedIn><UserButton /></SignedIn>
   </SuperSSOProvider>;
   ```

   An app with a server keeps the tokens there and gives the browser a cookie:

   ```ts
   import { superSSOAuth } from "@supersolutions/super-sso-server";

   export const auth = superSSOAuth({ issuer, clientId, clientSecret, cookieSecret, baseUrl });
   // route /api/auth/* to auth.handler, and read auth.getSession(request)
   ```

   Its pages use `<SuperSSOProvider>` with no `session`.

3. Check the token on your API:

   ```ts
   import { createVerifier } from "@supersolutions/super-sso-core";

   // The token from a plain sign-in is addressed to the app that signed in.
   const verifier = createVerifier({ issuer, audience: clientId });
   const result = await verifier.verifyHeader(request.headers.get("authorization"));
   ```

Runnable versions of each are in [`examples/`](examples/).

## Packages

All are named `@supersolutions/super-sso-<name>`.

| Package | For |
|---|---|
| [`react`](packages/bindings/react) | React components and hooks |
| [`vue`](packages/bindings/vue) | Vue 3 |
| [`svelte`](packages/bindings/svelte) | Svelte 5 |
| [`solid`](packages/bindings/solid) | Solid 2 |
| [`react-native`](packages/bindings/react-native) | React Native and Expo |
| [`web`](packages/bindings/web) | No framework: custom elements and plain DOM |
| [`client`](packages/client) | The sign-in itself, without any drawing |
| [`server`](packages/integrations/server) | Apps with a server: Next.js, SvelteKit, Nuxt, Astro, Remix, Hono, Bun, Deno, Workers |
| [`express`](packages/integrations/express), [`hono`](packages/integrations/hono) | Middleware for your API |
| [`mcp`](packages/integrations/mcp) | An MCP server behind Super SSO |
| [`core`](packages/core) | Token verification, API keys, plan checks |
| [`cli`](packages/cli) | `super-sso`: set up a project from a terminal or a coding agent |
| [Go](backends/go/ssoverify) | Verify agent and delegated tokens in a Go API |

## For coding agents

Read [`llms.txt`](llms.txt) to add Super SSO to an app, and
[`AGENTS.md`](AGENTS.md) to work on this repository. A running Super SSO also
serves its guides as Markdown at `/docs/overview.md`.

## Working here

```sh
pnpm install
pnpm verify          # layering, build, type check, tests, Go tests
pnpm build:examples
```

[`docs/DESIGN.md`](docs/DESIGN.md) says how the packages are layered and what is
still missing. Pull requests from outside are not accepted yet.

## Licence

[Apache-2.0](LICENSE). The Super SSO service itself is a separate, hosted
product and is not part of this repository.
