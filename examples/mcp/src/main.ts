// The front door of an MCP server: a client is told where to sign in, and only
// a token made for this server gets through. Register the address below as a
// resource in your Super SSO project, then hand the requests that pass to your
// MCP library.
import { serve } from "@hono/node-server";
import { protectMcp } from "@supersolutions/super-sso-mcp";

const env = process.env;

function setting(name: string): string {
  const value = env[name];
  if (!value) throw new Error(`${name} is not set: run \`super-sso init\` in this folder, see the README`);
  return value;
}
const port = Number(env.PORT ?? 3002);

const guard = protectMcp({
  issuer: setting("SUPER_SSO_ISSUER"),
  resource: env.MCP_URL ?? `http://localhost:${port}/mcp`,
});

async function handle(request: Request): Promise<Response> {
  if (guard.isMetadataRequest(request)) return guard.metadata();
  const result = await guard.authenticate(request);
  if (!result.ok) return result.response;
  return Response.json({ signedInAs: result.token.sub, scopes: result.token.scopes });
}

serve({ fetch: handle, port }, () => console.log(`http://localhost:${port}/mcp`));
