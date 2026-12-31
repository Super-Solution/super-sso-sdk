// A stand-in issuer for tests: real Ed25519 keys, discovery, JWKS and a token endpoint.
import { toBase64Url } from "../src/encoding.js";

export const ISSUER = "https://id.example.test/p/demo";
export const API = "https://api.example.test";

/** A stand-in issuer: real Ed25519 keys, discovery, JWKS and a token endpoint. */
export async function issuer() {
  const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const encode = (value: unknown) => toBase64Url(new TextEncoder().encode(JSON.stringify(value)));
  const state: Record<string, any> = { forms: [], idClaims: {} };

  async function sign(claims: Record<string, unknown>, typ = "JWT") {
    const now = Math.floor(Date.now() / 1000);
    const input = `${encode({ alg: "EdDSA", typ, kid: "k1" })}.${encode({
      iss: ISSUER,
      exp: now + 600,
      ...claims,
    })}`;
    const signature = await crypto.subtle.sign(
      { name: "Ed25519" },
      pair.privateKey,
      new TextEncoder().encode(input),
    );
    return `${input}.${toBase64Url(signature)}`;
  }

  async function answer(url: string, options?: any): Promise<Response> {
    if (state.down) throw new Error("connection refused");
    if (url.endsWith("/.well-known/openid-configuration")) {
      return Response.json({
        issuer: ISSUER,
        jwks_uri: `${ISSUER}/jwks`,
        authorization_endpoint: `${ISSUER}/authorize`,
        token_endpoint: `${ISSUER}/token`,
        end_session_endpoint: `${ISSUER}/logout`,
      });
    }
    if (url.endsWith("/jwks")) {
      state.keyReads = (state.keyReads ?? 0) + 1;
      return Response.json({ keys: [{ ...jwk, kid: state.kid ?? "k1" }, ...(state.otherKeys ?? [])] });
    }
    state.forms.push(new URLSearchParams(options.body));
    return Response.json({
      access_token: await sign({ sub: "u1", aud: "app", typ: "access", scope: "openid", ...state.accessClaims }),
      id_token: await sign({ sub: "u1", aud: "app", email: "a@example.test", ...state.idClaims }),
    });
  }

  const fetchImpl = answer as unknown as typeof fetch;

  return { sign, fetchImpl, state };
}

