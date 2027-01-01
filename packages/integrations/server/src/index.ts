// Server side of sign-in: authorization code + PKCE, session in an encrypted
// cookie. Written against the web Request/Response types, so it serves Next.js,
// SvelteKit, Nuxt, Astro, Remix, Hono, Bun, Deno and Workers alike.
import {
  createIssuer,
  errorBody,
  decoder,
  fromBase64Url,
  randomString,
  safeReturnTo,
  sha256,
  toBase64Url,
  type SignatureAlgorithm,
} from "@supersolutions/super-sso-core";
import { createSealer, readCookie, readLongCookie, writeCookie, writeLongCookie, type HeaderSource } from "./cookies.js";

export { safeReturnTo };

export interface SessionUser {
  id: string;
  email: string;
  emailVerified: boolean;
  name?: string;
  picture?: string;
  /** Set with the management API; the user cannot change it. */
  publicMetadata?: Record<string, unknown>;
}

export interface SessionOrganization {
  id: string;
  /** The person's role key there: `admin`, `member`, or one you defined. */
  role: string;
  permissions: string[];
  /** Ids of the teams they are in there. */
  groups: string[];
}

export interface Session {
  user: SessionUser;
  /** The organization this sign-in is for, if any. */
  organization: SessionOrganization | null;
  /** Send this to your own API and check it there with `@supersolutions/super-sso-core`. */
  accessToken: string;
  /** Unix seconds. */
  expiresAt: number;
}

export type SessionRequest = Request | HeaderSource;

export interface SuperSSOAuth {
  /** One handler for `GET` and `POST` on `<basePath>/*`. */
  handler(request: Request): Promise<Response>;
  getSession(source: SessionRequest): Promise<Session | null>;
  /** Everything the signed-in person belongs to, or null when signed out. */
  getOrganizations(source: SessionRequest): Promise<{ id: string; name: string; role: string }[] | null>;
}

export interface SuperSSOAuthOptions {
  issuer: string;
  clientId: string;
  clientSecret?: string;
  /** At least 32 characters; encrypts the session cookie. */
  cookieSecret: string;
  /** Where your app is served. */
  baseUrl: string;
  basePath?: string;
  scope?: string;
  fetch?: typeof fetch;
  /** Signature algorithms tried before the built-in ones. */
  algorithms?: SignatureAlgorithm[];
}

interface Stored {
  user: SessionUser;
  accessToken: string;
  expiresAt: number;
}

interface Flow {
  state: string;
  nonce: string;
  verifier: string;
  returnTo: string;
  remembered: boolean;
}

const SESSION = "super_sso_session";
const FLOW = "super_sso_flow";
const FLOW_SECONDS = 600;
// How long the browser remembers that there was a session, so that an expired
// one can be renewed without asking anything.
const SESSION_COOKIE_SECONDS = 30 * 24 * 60 * 60;

function redirect(location: string, cookies: string[] = []): Response {
  const headers = new Headers({ location, "cache-control": "no-store" });
  for (const cookie of cookies) headers.append("set-cookie", cookie);
  return new Response(null, { status: 302, headers });
}

/** The claims of a token this module has already received from the issuer. */
function payloadOf(token: string): Record<string, any> {
  try {
    return JSON.parse(decoder.decode(fromBase64Url(token.split(".")[1] ?? "")));
  } catch {
    return {};
  }
}

function json(body: unknown, status = 200): Response {
  return Response.json(body, { status, headers: { "cache-control": "no-store" } });
}

function refuse(code: string, status = 400): Response {
  return json({ error: errorBody(code) }, status);
}

export function superSSOAuth({
  issuer,
  clientId,
  clientSecret,
  cookieSecret,
  baseUrl,
  basePath = "/api/auth",
  scope = "openid email profile",
  fetch: fetchImpl = (...args) => globalThis.fetch(...args),
  algorithms,
}: SuperSSOAuthOptions): SuperSSOAuth {
  if (!clientId) throw new Error("super-sso: `clientId` is required (SUPER_SSO_CLIENT_ID)");
  if (!baseUrl) throw new Error("super-sso: `baseUrl` is required (where your app is served)");
  const source = createIssuer(issuer, fetchImpl, algorithms);
  const sealer = createSealer(cookieSecret);
  const app = baseUrl.replace(/\/+$/, "");
  const secure = app.startsWith("https:");
  const redirectUri = `${app}${basePath}/callback`;
  const clearFlow = () => writeCookie(FLOW, "", { maxAge: 0, secure });
  const clearSession = (headers: HeaderSource) => writeLongCookie(headers, SESSION, "", { maxAge: 0, secure });

  async function stored(headers: HeaderSource): Promise<Stored | null> {
    return sealer.open<Stored>(SESSION, readLongCookie(headers, SESSION));
  }

  // Public metadata and the organization are read from the access token
  // rather than stored twice.
  const userOf = (session: Stored): SessionUser => {
    const { public_metadata: metadata } = payloadOf(session.accessToken);
    return metadata ? { ...session.user, publicMetadata: metadata } : session.user;
  };

  const organizationOf = (session: Stored): SessionOrganization | null => {
    const claims = payloadOf(session.accessToken);
    if (!claims.org_id) return null;
    return {
      id: claims.org_id,
      role: claims.org_role,
      permissions: claims.org_permissions ?? [],
      groups: claims.org_groups ?? [],
    };
  };

  /** The organizations the signed-in person belongs to, or null when signed out. */
  async function getOrganizations(source_: SessionRequest) {
    const session = await getSession(source_);
    if (!session) return null;
    const { userinfo_endpoint: endpoint = `${source.issuer}/userinfo` } = await source.metadata();
    const response = await fetchImpl(endpoint, {
      headers: { authorization: `Bearer ${session.accessToken}` },
    });
    if (!response.ok) return null;
    const { organizations = [] }: any = await response.json();
    return organizations.map((o: any) => ({ id: o.org_id, name: o.name, role: o.role }));
  }

  /**
   * The signed-in user, or null. A session lasts as long as its access token;
   * send the browser to `/api/auth/login` to renew it, which is silent while
   * the person is still signed in at the issuer.
   */
  async function getSession(source_: SessionRequest): Promise<Session | null> {
    const headers = (source_ as Request)?.headers ?? (source_ as HeaderSource);
    const session = await stored(headers);
    if (!session || session.expiresAt <= Math.floor(Date.now() / 1000)) return null;
    return {
      user: userOf(session),
      organization: organizationOf(session),
      accessToken: session.accessToken,
      expiresAt: session.expiresAt,
    };
  }

  async function login(url: URL, headers: Headers) {
    // A renewal stays in the organization the last session was for.
    const asked = url.searchParams.get("organization");
    const last = asked === null ? await stored(headers) : null;
    const remembered = last ? (organizationOf(last)?.id ?? null) : null;
    const organization = asked || remembered;
    const flow = {
      state: randomString(),
      nonce: randomString(),
      verifier: randomString(48),
      returnTo: safeReturnTo(url.searchParams.get("returnTo")),
      remembered: remembered !== null,
    };
    const { authorization_endpoint: endpoint } = await source.metadata();
    const target = new URL(endpoint);
    for (const [key, value] of Object.entries({
      response_type: "code",
      client_id: clientId,
      redirect_uri: redirectUri,
      scope,
      state: flow.state,
      nonce: flow.nonce,
      code_challenge: toBase64Url(await sha256(flow.verifier)),
      code_challenge_method: "S256",
      ...(organization ? { organization } : {}),
    })) {
      target.searchParams.set(key, value);
    }
    const sealed = await sealer.seal(FLOW, flow);
    return redirect(target.href, [writeCookie(FLOW, sealed, { maxAge: FLOW_SECONDS, secure })]);
  }

  async function callback(request: Request, url: URL) {
    const flow = await sealer.open<Flow>(FLOW, readCookie(request.headers, FLOW));
    const state = url.searchParams.get("state");
    if (!flow || !state || state !== flow.state) {
      return refuse("invalid_state");
    }
    const from = url.searchParams.get("iss");
    if (from && from !== source.issuer) return refuse("wrong_issuer");
    const failure = url.searchParams.get("error");
    if (failure === "access_denied" && flow.remembered) {
      // Removed from the organization since: sign in without one.
      const again = new URLSearchParams({ returnTo: flow.returnTo, organization: "" });
      return redirect(`${app}${basePath}/login?${again}`, [
        ...clearSession(request.headers),
        clearFlow(),
      ]);
    }
    if (failure) return refuse(failure);
    const code = url.searchParams.get("code");
    if (!code) return refuse("missing_code");

    const { token_endpoint: endpoint } = await source.metadata();
    const form = new URLSearchParams({
      grant_type: "authorization_code",
      client_id: clientId,
      code,
      redirect_uri: redirectUri,
      code_verifier: flow.verifier,
    });
    if (clientSecret) form.set("client_secret", clientSecret);
    const response = await fetchImpl(endpoint, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: form.toString(),
    });
    const tokens: any = await response.json().catch(() => ({}));
    if (!response.ok) return refuse(tokens.error ?? "token_exchange_failed");

    const { claims } = await source.verifyJwt(tokens.id_token, [clientId]);
    if (claims.nonce !== flow.nonce) return refuse("wrong_nonce");
    const session = {
      user: {
        id: claims.sub,
        email: claims.email,
        emailVerified: claims.email_verified === true,
        ...(claims.name ? { name: claims.name } : {}),
        ...(claims.picture ? { picture: claims.picture } : {}),
      },
      accessToken: tokens.access_token,
      expiresAt: claims.exp,
    };
    const sealed = await sealer.seal(SESSION, session);
    return redirect(`${app}${flow.returnTo}`, [
      ...writeLongCookie(request.headers, SESSION, sealed, { maxAge: SESSION_COOKIE_SECONDS, secure }),
      clearFlow(),
    ]);
  }

  async function logout(headers: Headers) {
    const metadata = await source.metadata();
    let target = `${app}/`;
    if (metadata.end_session_endpoint) {
      const url = new URL(metadata.end_session_endpoint);
      url.searchParams.set("client_id", clientId);
      url.searchParams.set("post_logout_redirect_uri", target);
      target = url.href;
    }
    return redirect(target, [...clearSession(headers), clearFlow()]);
  }

  /** One handler for `GET` and `POST` on `/api/auth/[...sso]`. */
  async function handler(request: Request): Promise<Response> {
    const url = new URL(request.url);
    switch (url.pathname.replace(/\/+$/, "").split("/").pop()) {
      case "login":
        return login(url, request.headers);
      case "callback":
        return callback(request, url);
      case "logout":
        return logout(request.headers);
      case "account":
        // The hosted page where people change how they sign in.
        return redirect(`${source.issuer}/account`);
      case "manage-organizations":
        return redirect(`${source.issuer}/account/organizations`);
      case "me": {
        const session = await getSession(request.headers);
        // `expired` tells the browser a silent renewal is worth a try.
        const expired = !session && (await stored(request.headers)) !== null;
        return json({
          user: session?.user ?? null,
          organization: session?.organization ?? null,
          expired,
        });
      }
      case "organizations": {
        const organizations = await getOrganizations(request.headers);
        return organizations ? json({ organizations }) : refuse("signed_out", 401);
      }
      default:
        return refuse("not_found", 404);
    }
  }

  return { handler, getSession, getOrganizations };
}
