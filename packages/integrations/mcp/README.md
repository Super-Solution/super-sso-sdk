# @supersolutions/super-sso-mcp

Put an MCP server behind Super SSO. Clients such as Claude Code discover where to
sign in from the metadata document and the `401` challenge (RFC 9728).

```ts
import { protectMcp } from "@supersolutions/super-sso-mcp";

const guard = protectMcp({ issuer, resource: "https://api.example.com/mcp", scopes: ["notes.read"] });

export async function handle(request: Request) {
  if (guard.isMetadataRequest(request)) return guard.metadata();
  const result = await guard.authenticate(request);
  if (!result.ok) return result.response;
  if (!result.token.scopes.includes("notes.write")) return guard.needs("notes.write");
  // result.token.sub is the person
}
```

Register the `resource` address and its permissions in your project first.
