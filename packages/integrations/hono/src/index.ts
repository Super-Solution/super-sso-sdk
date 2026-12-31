// Hono: `app.use("/api/*", requireAuth({ issuer, audience }))`, then
// `c.get("auth")`.
import { createVerifier, errorBody, type Verifier } from "@supersolutions/super-sso-core";

export interface RequireAuthOptions {
  issuer?: string;
  audience?: string | string[];
  /** Every one of these must be on the token. */
  scopes?: string[];
  verifier?: Verifier;
}

/** Sets `c.get("auth")` to the verified token. */
export function requireAuth({ scopes = [], verifier, issuer, audience }: RequireAuthOptions) {
  const check = verifier ?? createVerifier({ issuer: issuer!, audience: audience! });
  return async (c: any, next: () => Promise<void>): Promise<any> => {
    const result = await check.verifyHeader(c.req.header("authorization"));
    if (!result.ok) {
      c.header("www-authenticate", 'Bearer error="invalid_token"');
      return c.json({ error: errorBody(result.error) }, 401);
    }
    if (!scopes.every((scope) => result.token.scopes.includes(scope))) {
      c.header("www-authenticate", `Bearer error="insufficient_scope", scope="${scopes.join(" ")}"`);
      return c.json({ error: errorBody("insufficient_scope") }, 403);
    }
    c.set("auth", result.token);
    await next();
  };
}
