# Working in super-sso-sdk

Libraries an application installs to use Super SSO. The service itself lives in
another, private repository; nothing here may depend on its source.

## Map

| Path | What |
|---|---|
| `packages/core` | token verification; no framework, no DOM |
| `packages/client` | sign-in without drawing, and `SessionSource` |
| `packages/bindings/*` | one package per framework; `web` draws for Vue, Svelte and Solid |
| `packages/integrations/*` | server side: cookie sessions, Express, Hono, MCP |
| `packages/cli` | `super-sso`, plain Node, no build step |
| `backends/go` | Go verification |
| `conformance/` | test cases shared with the service; changing one is a wire change |
| `examples/` | runnable apps, never published |
| `scripts/` | the layering check, the packed-install test and the browser end-to-end run |
| `docs/RELEASING.md` | how a version is published |

## Before a commit

`pnpm verify` must pass, and `pnpm build:examples` after touching an example or
a package's public surface.

## Rules

- A lower layer never imports a higher one; `pnpm check:architecture` enforces it.
- A component is written once per way of drawing and takes its state from a
  `SessionSource`. A new control goes into `web` (for Vue, Svelte, Solid),
  `react` and `react-native`.
- Words shown to people live in `packages/client/src/labels.ts`, in `en` and
  `zh-TW`.
- An error message says what to set or do.
- Add no wrapper that only renames something.
- Releases happen only when the owner says so.
- Nothing internal goes in this repository: no hosts, project IDs, keys or
  plans beyond what `docs/` already says.
