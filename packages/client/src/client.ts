// Sign-in for an app that has no server of its own: authorization code + PKCE
// from a public client, and refresh tokens that are spent one at a time.
// Nothing here assumes a browser, so it also runs in React Native.

import { errorBody, toBase64Url } from "@supersolutions/super-sso-core";

export interface ClientUser {
  id: string;
  email?: string;
  emailVerified: boolean;
  name?: string;
  picture?: string;
  organizationId?: string;
  organizationRole?: string;
}

export interface TokenStorage {
  get(key: string): string | null | Promise<string | null>;
  set(key: string, value: string): unknown;
  remove(key: string): unknown;
}

export interface AuthClientOptions {
  /** The project's issuer address. */
  issuer: string;
  /** A public app: no secret. */
  clientId: string;
  redirectUri: string;
  scope?: string;
  storage: TokenStorage;
  /** Held while the refresh token is spent. */
  lock?: <T>(work: () => Promise<T>) => Promise<T>;
  randomBytes?: (length: number) => Uint8Array;
  sha256?: (text: string) => Promise<Uint8Array>;
  fetch?: typeof fetch;
}

export interface AuthClient {
  issuer: string;
  redirectUri: string;
  authorizationUrl(options?: { returnTo?: string; organization?: string }): Promise<string>;
  completeSignIn(address: string): Promise<{ user: ClientUser; returnTo?: string }>;
  getAccessToken(): Promise<string | null>;
  getUser(): Promise<ClientUser | null>;
  signOut(options?: { returnTo?: string }): Promise<string | null>;
  subscribe(listener: (user: ClientUser | null) => void): () => void;
}

interface Stored {
  user: ClientUser;
  accessToken: string;
  refreshToken?: string;
  expiresAt: number;
}

/** The claims of a token the issuer has just handed us over TLS. */
export function claimsOf(token: string): Record<string, any> {
  const raw = atob((token.split(".")[1] ?? "").replaceAll("-", "+").replaceAll("_", "/"));
  const escaped = [...raw].map((c) => `%${c.charCodeAt(0).toString(16).padStart(2, "0")}`).join("");
  return JSON.parse(decodeURIComponent(escaped));
}

const query = (fields: Record<string, string | undefined>) =>
  Object.entries(fields)
    .filter(([, value]) => value !== undefined && value !== "")
    .map(([key, value]) => `${encodeURIComponent(key)}=${encodeURIComponent(value as string)}`)
    .join("&");

/** `?a=b` of any address, including `myapp://callback?a=b`. */
export function parseQuery(address: string): Record<string, string> {
  const text = String(address).split("#")[0] ?? "";
  const start = text.indexOf("?");
  const out: Record<string, string> = {};
  if (start < 0) return out;
  for (const pair of text.slice(start + 1).split("&")) {
    if (!pair) continue;
    const [key = "", ...rest] = pair.split("=");
    const decode = (v = "") => decodeURIComponent(v.replaceAll("+", " "));
    out[decode(key)] = decode(rest.join("="));
  }
  return out;
}

export class SignInError extends Error {
  code: string;
  /** What to do next. */
  hint: string;
  constructor(code: string, description?: string) {
    const { message, hint } = errorBody(code);
    super(description ?? `${code}: ${message}`);
    this.code = code;
    this.hint = hint;
  }
}

const userOf = (claims: Record<string, any>): ClientUser => ({
  id: claims.sub,
  email: claims.email,
  emailVerified: claims.email_verified === true,
  ...(claims.name ? { name: claims.name } : {}),
  ...(claims.picture ? { picture: claims.picture } : {}),
  ...(claims.org_id ? { organizationId: claims.org_id, organizationRole: claims.org_role } : {}),
});

const webRandom = (length: number): Uint8Array => crypto.getRandomValues(new Uint8Array(length));
const webSha256 = async (text: string): Promise<Uint8Array> =>
  new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));

export function createAuthClient({
  issuer,
  clientId,
  redirectUri,
  scope = "openid email profile",
  storage,
  lock = <T>(work: () => Promise<T>) => work(),
  randomBytes = webRandom,
  sha256 = webSha256,
  fetch: fetcher = (...args) => globalThis.fetch(...args),
}: AuthClientOptions): AuthClient {
  if (!issuer) throw new Error("super-sso: `issuer` is required");
  if (!clientId) throw new Error("super-sso: `clientId` is required");
  if (!redirectUri) throw new Error("super-sso: `redirectUri` is required");
  if (!storage) throw new Error("super-sso: `storage` is required");
  const base = issuer.replace(/\/+$/, "");
  const sessionKey = `super-sso.session.${clientId}`;
  const flowKey = `super-sso.flow.${clientId}`;
  const listeners = new Set<(user: ClientUser | null) => void>();
  let discovered: any;
  let refreshing: Promise<Stored | null> | undefined;

  const random = () => toBase64Url(randomBytes(32));

  async function metadata() {
    if (!discovered) {
      const response = await fetcher(`${base}/.well-known/openid-configuration`);
      if (!response.ok) throw new SignInError("discovery_failed");
      const found = await response.json();
      if (found.issuer !== base) throw new SignInError("wrong_issuer", `use ${found.issuer} as the issuer`);
      discovered = found;
    }
    return discovered;
  }

  async function read<T = any>(key: string): Promise<T | null> {
    try {
      return JSON.parse((await storage.get(key)) ?? "null");
    } catch {
      return null;
    }
  }

  async function keep(session: Stored | null) {
    if (session) await storage.set(sessionKey, JSON.stringify(session));
    else await storage.remove(sessionKey);
    for (const listener of listeners) listener(session?.user ?? null);
  }

  async function exchange(fields: Record<string, string | undefined>): Promise<any> {
    const { token_endpoint: endpoint } = await metadata();
    const response = await fetcher(endpoint, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: query({ ...fields, client_id: clientId }),
    });
    const tokens: any = await response.json().catch(() => ({}));
    if (!response.ok) throw new SignInError(tokens.error ?? "token_exchange_failed", tokens.error_description);
    return tokens;
  }

  function sessionFrom(tokens: any, nonce?: string): Stored {
    const claims = claimsOf(tokens.id_token);
    if (claims.iss !== base || ![claims.aud].flat().includes(clientId)) throw new SignInError("wrong_token");
    if (nonce && claims.nonce !== nonce) throw new SignInError("wrong_nonce");
    return {
      user: userOf(claims),
      accessToken: tokens.access_token,
      refreshToken: tokens.refresh_token,
      // By this device's clock, whatever the issuer's says.
      expiresAt: Date.now() + (tokens.expires_in ?? 0) * 1000,
    };
  }

  /** Where to send the person. Remembers what is needed to finish. */
  async function authorizationUrl({ returnTo, organization }: { returnTo?: string; organization?: string } = {}) {
    const flow = { state: random(), nonce: random(), verifier: random(), returnTo };
    const { authorization_endpoint: endpoint } = await metadata();
    await storage.set(flowKey, JSON.stringify(flow));
    return `${endpoint}?${query({
      response_type: "code",
      client_id: clientId,
      redirect_uri: redirectUri,
      scope,
      state: flow.state,
      nonce: flow.nonce,
      code_challenge: toBase64Url(await sha256(flow.verifier)),
      code_challenge_method: "S256",
      organization,
    })}`;
  }

  /** Finish with the address the person came back to. */
  async function completeSignIn(address: string) {
    const answer = parseQuery(address);
    const flow = await read(flowKey);
    if (!flow || !answer.state || answer.state !== flow.state) {
      throw new SignInError("invalid_state", "Start signing in again.");
    }
    await storage.remove(flowKey);
    if (answer.iss && answer.iss !== base) throw new SignInError("wrong_issuer");
    if (answer.error) throw new SignInError(answer.error, answer.error_description);
    if (!answer.code) throw new SignInError("missing_code");
    const tokens = await exchange({
      grant_type: "authorization_code",
      code: answer.code,
      redirect_uri: redirectUri,
      code_verifier: flow.verifier,
    });
    const session = sessionFrom(tokens, flow.nonce);
    await keep(session);
    return { user: session.user, returnTo: flow.returnTo };
  }

  const fresh = (session: Stored) => session.expiresAt - 30_000 > Date.now();

  async function renew() {
    return lock<Stored | null>(async () => {
      // Another tab may have renewed while this one waited for the lock.
      const session = await read<Stored>(sessionKey);
      if (!session) return null;
      if (fresh(session)) return session;
      if (!session.refreshToken) {
        await keep(null);
        return null;
      }
      try {
        const tokens = await exchange({ grant_type: "refresh_token", refresh_token: session.refreshToken });
        const next = sessionFrom(tokens);
        await keep(next);
        return next;
      } catch (error: any) {
        // Refused for good. A network failure keeps the session for later.
        if (error.code !== "invalid_grant") throw error;
        await keep(null);
        return null;
      }
    });
  }

  /** A token that is good now, renewed if need be, or null when signed out. */
  async function getAccessToken() {
    const session = await read<Stored>(sessionKey);
    if (!session) return null;
    if (fresh(session)) return session.accessToken;
    // One refresh token can be spent once: callers share the same attempt.
    refreshing ??= renew().finally(() => {
      refreshing = undefined;
    });
    return (await refreshing)?.accessToken ?? null;
  }

  const getUser = async () => (await read<Stored>(sessionKey))?.user ?? null;

  /** Forget the session here and at the issuer. Returns the address that also
   *  ends the issuer's own sign-in, for the caller to open. */
  async function signOut({ returnTo }: { returnTo?: string } = {}) {
    const session = await read<Stored>(sessionKey);
    await keep(null);
    const found = await metadata().catch(() => null);
    if (session?.refreshToken && found?.revocation_endpoint) {
      await fetcher(found.revocation_endpoint, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: query({ token: session.refreshToken, client_id: clientId }),
      }).catch(() => {});
    }
    if (!found?.end_session_endpoint) return null;
    return `${found.end_session_endpoint}?${query({ client_id: clientId, post_logout_redirect_uri: returnTo })}`;
  }

  return {
    issuer: base,
    redirectUri,
    authorizationUrl,
    completeSignIn,
    getAccessToken,
    getUser,
    signOut,
    /** Told the user, or null, whenever that changes. */
    subscribe(listener) {
      listeners.add(listener);
      return () => void listeners.delete(listener);
    },
  };
}
