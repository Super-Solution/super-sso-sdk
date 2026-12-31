# Design

## Layers

```
core ── client ── web ── vue, svelte, solid
                 └────── react ── react-native
core ── integrations (server, express, hono, mcp)
```

`core` knows tokens. `client` knows sign-in and offers one `SessionSource`,
whether the tokens stay on a server (`createRouteSession`) or on the device
(`createBrowserSession`, `createNativeSession`). Every component draws from that
one interface, so it works both ways without knowing which.

The controls are written three times: on the DOM (`web`, reused by Vue, Svelte
and Solid), in React (so that server rendering and props behave as React users
expect) and in React Native.

## The Super Kit principles

| Principle | Here |
|---|---|
| Agent friendly | `llms.txt`, a CLI that never prompts and has `--json`, errors that say what to set |
| Many frameworks | React, Vue, Svelte, Solid, React Native, custom elements |
| Pluggable | your own `SessionSource`, token storage, `fetch`, signature algorithms |
| Developer experience | `super-sso init` writes the settings; one object to set up |
| Features | sign-in, organizations, permissions, plans, API keys, delegated tokens, MCP |
| Looks and theming | `--sso-*` CSS variables, dark mode, your own class names, `en` and `zh-TW` |
| No needless wrappers | plain web `Request` / `Response`; frameworks are not wrapped |
| Works with other kits | `server` and `core` fit any route handler or agent server |

## Testing

Unit tests run against a stand-in issuer. `conformance/` holds the cases the
service and every language must agree on. `scripts/e2e.mjs` starts a real server
build and walks every example in a browser; it is for maintainers, who have the
server.

## Not here yet

- A management SDK (create users and organizations from your backend). It waits
  for typed responses in the service's OpenAPI description.
- Token verification in Python and Rust, and access-token verification in Go.
- The kit for agents that call with their own identity.
- Swift, Kotlin and Flutter.
