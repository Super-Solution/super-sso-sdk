// Put an MCP server behind Super SSO: clients such as Claude Code discover where
// to sign in from the metadata document and the 401 challenge (RFC 9728).
import { errorBody, createVerifier, type VerifiedToken } from "@supersolutions/super-sso-core";

const METADATA = "/.well-known/oauth-protected-resource";

export interface McpGuard {
  isMetadataRequest(request: Request): boolean;
  metadata(): Response;
  authenticate(request: Request): Promise<{ ok: true; token: VerifiedToken } | { ok: false; response: Response }>;
  /** The 403 that tells a client which extra permission to ask for. */
  needs(scope: string): Response;
}

export function protectMcp({
  issuer,
  resource,
  scopes = [],
  fetch,
}: {
  issuer: string;
  resource: string;
  scopes?: string[];
  fetch?: typeof globalThis.fetch;
}): McpGuard {
  const verifier = createVerifier({ issuer, audience: resource, ...(fetch ? { fetch } : {}) });
  const target = new URL(resource);
  const path = target.pathname === "/" ? "" : target.pathname;
  const metadataUrl = `${target.origin}${METADATA}${path}`;
  const cors = { "access-control-allow-origin": "*" };

  function challenge(status: number, error?: string, scope?: string): Response {
    const parts = [`resource_metadata="${metadataUrl}"`];
    if (error) parts.unshift(`error="${error}"`);
    if (scope) parts.push(`scope="${scope}"`);
    return new Response(JSON.stringify({ error: errorBody(error ?? "unauthorized") }), {
      status,
      headers: {
        ...cors,
        "content-type": "application/json",
        "www-authenticate": `Bearer ${parts.join(", ")}`,
        "access-control-expose-headers": "www-authenticate",
      },
    });
  }

  return {
    isMetadataRequest(request: Request) {
      const { pathname } = new URL(request.url);
      return pathname === `${METADATA}${path}` || pathname === METADATA;
    },
    metadata() {
      return Response.json(
        {
          resource,
          authorization_servers: [issuer.replace(/\/+$/, "")],
          scopes_supported: scopes,
          bearer_methods_supported: ["header"],
        },
        { headers: cors },
      );
    },
    async authenticate(request: Request) {
      const result = await verifier.verifyHeader(request.headers.get("authorization"));
      if (result.ok) return result;
      const error = result.error === "missing_token" ? undefined : "invalid_token";
      return { ok: false as const, response: challenge(401, error, scopes.join(" ")) };
    },
    needs(scope: string) {
      return challenge(403, "insufficient_scope", scope);
    },
  };
}
