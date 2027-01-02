// Express (and anything with `(req, res, next)`): refuse requests without a
// good access token, and put what it says on `req.auth`.
import { createVerifier, errorBody, type VerifiedToken, type Verifier } from "@supersolutions/super-sso-core";

export interface RequireAuthOptions {
  issuer?: string;
  audience?: string | string[];
  /** Every one of these must be on the token. */
  scopes?: string[];
  verifier?: Verifier;
}

interface AuthRequest {
  headers: { authorization?: string | undefined };
  auth?: VerifiedToken;
}

export function requireAuth({ scopes = [], verifier, issuer, audience }: RequireAuthOptions) {
  const check = verifier ?? createVerifier({ issuer: issuer!, audience: audience! });
  return async (req: AuthRequest, res: any, next: (error?: unknown) => void): Promise<unknown> => {
    try {
      const result = await check.verifyHeader(req.headers.authorization);
      if (!result.ok) {
        res.setHeader("www-authenticate", 'Bearer error="invalid_token"');
        return res.status(401).json({ error: errorBody(result.error) });
      }
      const missing = scopes.filter((scope) => !result.token.scopes.includes(scope));
      if (missing.length) {
        res.setHeader("www-authenticate", `Bearer error="insufficient_scope", scope="${scopes.join(" ")}"`);
        return res.status(403).json({ error: errorBody("insufficient_scope") });
      }
      req.auth = result.token;
      return next();
    } catch (error) {
      return next(error);
    }
  };
}
