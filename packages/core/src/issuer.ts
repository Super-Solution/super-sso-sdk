// What an issuer publishes about itself: discovery metadata and signing keys.
import { builtIn, type SignatureAlgorithm } from "./algorithms.js";
import { errorBody } from "./errors.js";
import { decoder, encoder, fromBase64Url } from "./encoding.js";

const METADATA_TTL_MS = 5 * 60 * 1000;
// Keys are read again this often, so that one the issuer withdrew stops being
// accepted. While the issuer does not answer they go on for a while longer.
const KEYS_TTL_MS = 5 * 60 * 1000;
const KEYS_MAX_AGE_MS = 60 * 60 * 1000;
// An unknown key id triggers a refetch, but a flood of made-up ids must not
// turn this process into a request cannon aimed at the issuer.
const REFETCH_MIN_MS = 30 * 1000;
const LEEWAY_SECONDS = 30;

export class TokenError extends Error {
  code: string;
  /** What to do next. */
  hint: string;
  constructor(code: string) {
    const { message, hint } = errorBody(code);
    super(`${code}: ${message}`);
    this.code = code;
    this.hint = hint;
  }
}

/** The parts of the discovery document the SDK reads. */
export interface IssuerMetadata {
  issuer: string;
  jwks_uri: string;
  authorization_endpoint: string;
  token_endpoint: string;
  userinfo_endpoint?: string;
  end_session_endpoint?: string;
  revocation_endpoint?: string;
  [field: string]: unknown;
}

export interface Issuer {
  issuer: string;
  metadata(): Promise<IssuerMetadata>;
  /** Signature, issuer, audience and time. Returns the header and claims. */
  verifyJwt(token: string, audiences: string[]): Promise<{ header: any; claims: any }>;
}

interface Loaded {
  algorithm: SignatureAlgorithm;
  key: unknown;
}

export function createIssuer(
  issuer: string,
  fetchImpl: typeof fetch = (...args) => globalThis.fetch(...args),
  algorithms: SignatureAlgorithm[] = [],
): Issuer {
  if (!issuer) throw new Error("super-sso: `issuer` is required (see SUPER_SSO_ISSUER)");
  const base = issuer.replace(/\/+$/, "");
  // Yours first, so that it stands in for one the runtime has.
  const known = [...algorithms, ...builtIn];
  let cachedMetadata: IssuerMetadata | undefined;
  let metadataAt = 0;
  let keys = new Map<string, Loaded | null>();
  let keysAt = 0;
  let askedAt = 0;
  let loading: Promise<void> | undefined;

  async function getJson(url: string): Promise<any> {
    const response = await fetchImpl(url, { headers: { accept: "application/json" } });
    if (!response.ok) throw new Error(`super-sso: ${url} answered ${response.status}`);
    return response.json();
  }

  async function metadata(): Promise<IssuerMetadata> {
    if (cachedMetadata && Date.now() - metadataAt < METADATA_TTL_MS) return cachedMetadata;
    const found: IssuerMetadata = await getJson(`${base}/.well-known/openid-configuration`);
    if (found.issuer !== base) {
      throw new Error(`super-sso: ${base} describes itself as ${found.issuer}; use that as the issuer`);
    }
    cachedMetadata = found;
    metadataAt = Date.now();
    return found;
  }

  /** A key set may hold keys for algorithms this process cannot check. */
  async function open(jwk: Record<string, any>): Promise<Loaded | null> {
    for (const algorithm of known) {
      try {
        const key = await algorithm.load(jwk);
        if (key) return { algorithm, key };
      } catch {
        // This runtime lacks the algorithm, or the key is malformed.
      }
    }
    return null;
  }

  async function loadKeys(): Promise<void> {
    const { jwks_uri: uri } = await metadata();
    const set = await getJson(uri);
    const next = new Map<string, Loaded | null>();
    for (const jwk of set.keys ?? []) next.set(jwk.kid, await open(jwk));
    keys = next;
    keysAt = Date.now();
  }

  /** One request at a time, however many tokens are waiting for it. */
  function refresh(): Promise<void> {
    askedAt = Date.now();
    loading ??= loadKeys().finally(() => {
      loading = undefined;
    });
    return loading;
  }

  async function keyFor(kid: string): Promise<Loaded | null | undefined> {
    const now = Date.now();
    const mayAsk = now - askedAt > REFETCH_MIN_MS;
    if (loading || (mayAsk && (!keys.has(kid) || now - keysAt > KEYS_TTL_MS))) {
      try {
        await refresh();
      } catch (error) {
        // Try again in a moment; what we have is good until then.
        if (!keys.has(kid)) {
          askedAt = 0;
          throw error;
        }
      }
    }
    if (Date.now() - keysAt > KEYS_MAX_AGE_MS) {
      throw new Error(`super-sso: the signing keys of ${base} could not be read for an hour`);
    }
    return keys.get(kid);
  }

  async function verifyJwt(token: string, audiences: string[]) {
    const parts = String(token).split(".");
    const [head = "", body = "", tail = ""] = parts;
    if (parts.length !== 3) throw new TokenError("malformed_token");
    let header: any;
    let claims: any;
    let signature: Uint8Array;
    try {
      header = JSON.parse(decoder.decode(fromBase64Url(head)));
      claims = JSON.parse(decoder.decode(fromBase64Url(body)));
      signature = fromBase64Url(tail);
    } catch {
      throw new TokenError("malformed_token");
    }
    if (typeof header.kid !== "string" || !known.some(({ name }) => name === header.alg)) {
      throw new TokenError("unsupported_token");
    }
    const found = await keyFor(header.kid);
    if (found === undefined) throw new TokenError("unknown_key");
    // The issuer's, but not one this runtime can use: for ML-DSA-65, run
    // Node.js 24.7 or newer, or pass `algorithms`.
    if (found === null) throw new TokenError("unsupported_key");
    // The key decides the algorithm; the token only has to agree.
    if (found.algorithm.name !== header.alg) throw new TokenError("unsupported_token");
    const message = encoder.encode(`${head}.${body}`);
    const valid = await found.algorithm.verify(found.key, signature, message);
    if (!valid) throw new TokenError("bad_signature");
    const now = Math.floor(Date.now() / 1000);
    if (claims.iss !== base) throw new TokenError("wrong_issuer");
    if (typeof claims.exp !== "number" || claims.exp + LEEWAY_SECONDS < now) {
      throw new TokenError("token_expired");
    }
    if (typeof claims.nbf === "number" && claims.nbf - LEEWAY_SECONDS > now) {
      throw new TokenError("token_not_yet_valid");
    }
    const given = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!given.some((aud: string) => audiences.includes(aud))) throw new TokenError("wrong_audience");
    return { header, claims };
  }

  return { issuer: base, metadata, verifyJwt };
}
