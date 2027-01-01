// Who is signed in, whichever way they signed in. Every UI package draws from a
// `SessionSource`, so a component is written once for server apps and
// single-page apps alike.
import { createBrowserClient, type BrowserClient, type BrowserClientOptions } from "./browser.js";
import { claimsOf, type ClientUser } from "./client.js";

export interface SessionUser {
  id: string;
  email?: string;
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

export interface OrganizationSummary {
  id: string;
  name: string;
  role: string;
}

export interface SessionState {
  user: SessionUser | null;
  organization: SessionOrganization | null;
  loading: boolean;
  error: unknown;
}

export interface SignInOptions {
  returnTo?: string;
  organization?: string;
}

export interface SessionSource {
  getState(): SessionState;
  /** Told after every change of `getState()`. */
  subscribe(listener: () => void): () => void;
  /** Reads who is signed in. Only the first call does anything. */
  start(): Promise<void>;
  signIn(options?: SignInOptions): void | Promise<void>;
  signOut(): void | Promise<void>;
  organizations(): Promise<OrganizationSummary[]>;
  /** A plain link that signs in, where there is one (an app with a server). */
  signInHref(options?: SignInOptions): string | null;
  signOutHref(): string | null;
  /** The hosted pages where people change how they sign in. */
  accountHref: string;
  manageOrganizationsHref: string;
  /** Only where the token is on the device. */
  getAccessToken?(): Promise<string | null>;
}

const SIGNED_OUT: SessionState = { user: null, organization: null, loading: false, error: null };

function store() {
  let state: SessionState = { user: null, organization: null, loading: true, error: null };
  const listeners = new Set<() => void>();
  return {
    getState: () => state,
    set(next: SessionState) {
      state = next;
      for (const listener of listeners) listener();
    },
    subscribe(listener: () => void) {
      listeners.add(listener);
      return () => void listeners.delete(listener);
    },
  };
}

// A renewal that keeps failing must not bounce the page forever.
function renewedRecently(): boolean {
  try {
    const last = Number(sessionStorage.getItem("super_sso_renewed") ?? 0);
    if (Date.now() - last < 60_000) return true;
    sessionStorage.setItem("super_sso_renewed", String(Date.now()));
    return false;
  } catch {
    return true;
  }
}

/**
 * Over the `/api/auth/*` routes of `@supersolutions/super-sso-server`. Tokens
 * stay on the server; the browser only learns who is signed in.
 */
export function createRouteSession({ basePath = "/api/auth" }: { basePath?: string } = {}): SessionSource {
  const state = store();
  let started: Promise<void> | undefined;

  const signInHref = ({ returnTo = "/", organization }: SignInOptions = {}) => {
    const pick = organization === undefined ? "" : `organization=${encodeURIComponent(organization)}&`;
    return `${basePath}/login?${pick}returnTo=${encodeURIComponent(returnTo)}`;
  };

  async function load() {
    try {
      const response = await fetch(`${basePath}/me`, { credentials: "same-origin" });
      const body: any = await response.json();
      if (body.expired && !renewedRecently()) {
        window.location.assign(signInHref({ returnTo: window.location.pathname + window.location.search }));
        return;
      }
      state.set({ ...SIGNED_OUT, user: body.user, organization: body.organization ?? null });
    } catch (error) {
      state.set({ ...SIGNED_OUT, error });
    }
  }

  return {
    getState: state.getState,
    subscribe: state.subscribe,
    start: () => (started ??= load()),
    signIn: (options) => window.location.assign(signInHref(options)),
    signOut: () => window.location.assign(`${basePath}/logout`),
    async organizations() {
      const response = await fetch(`${basePath}/organizations`, { credentials: "same-origin" });
      const body: any = await response.json();
      return body.organizations ?? [];
    },
    signInHref,
    signOutHref: () => `${basePath}/logout`,
    accountHref: `${basePath}/account`,
    manageOrganizationsHref: `${basePath}/manage-organizations`,
  };
}

/** What a client that keeps tokens on the device has to offer. */
export interface TokenClient {
  issuer: string;
  getUser(): Promise<ClientUser | null>;
  getAccessToken(): Promise<string | null>;
  subscribe(listener: (user: ClientUser | null) => void): () => void;
  signIn(options?: SignInOptions): Promise<unknown>;
  signOut(): Promise<unknown>;
}

export interface ClientSessionOptions {
  /** Runs before the first read, to finish a sign-in that is on its way back. */
  finish?: () => Promise<void>;
  fetch?: typeof fetch;
}

/** Over a client that holds the tokens itself: a browser or a phone. */
export function createClientSession(client: TokenClient, options: ClientSessionOptions = {}): SessionSource {
  const state = store();
  const fetcher = options.fetch ?? ((...args: Parameters<typeof fetch>) => globalThis.fetch(...args));
  let started: Promise<void> | undefined;
  let reading = 0;

  async function read(user: ClientUser | null) {
    const turn = ++reading;
    let organization: SessionOrganization | null = null;
    let error: unknown = null;
    if (user?.organizationId) {
      let permissions: string[] = [];
      let groups: string[] = [];
      try {
        const token = await client.getAccessToken();
        const claims = token ? claimsOf(token) : {};
        permissions = claims.org_permissions ?? [];
        groups = claims.org_groups ?? [];
      } catch (failure) {
        // An unreadable or unrenewable token grants nothing.
        error = failure;
      }
      organization = { id: user.organizationId, role: user.organizationRole ?? "", permissions, groups };
    }
    // A newer change overtook this one.
    if (turn === reading) state.set({ user, organization, loading: false, error });
  }

  async function load() {
    client.subscribe((user) => void read(user));
    try {
      await options.finish?.();
      await read(await client.getUser());
    } catch (error) {
      state.set({ ...SIGNED_OUT, error });
    }
  }

  return {
    getState: state.getState,
    subscribe: state.subscribe,
    start: () => (started ??= load()),
    signIn: async (signInOptions) => void (await client.signIn(signInOptions)),
    signOut: async () => void (await client.signOut()),
    async organizations() {
      const token = await client.getAccessToken();
      if (!token) return [];
      const response = await fetcher(`${client.issuer}/userinfo`, {
        headers: { authorization: `Bearer ${token}` },
      });
      if (!response.ok) return [];
      const body: any = await response.json();
      return (body.organizations ?? []).map((o: any) => ({ id: o.org_id, name: o.name, role: o.role }));
    },
    signInHref: () => null,
    signOutHref: () => null,
    accountHref: `${client.issuer}/account`,
    manageOrganizationsHref: `${client.issuer}/account/organizations`,
    getAccessToken: client.getAccessToken,
  };
}

export type BrowserSession = SessionSource & { client: BrowserClient; getAccessToken(): Promise<string | null> };

/** For a single-page app: signs in from the browser and finishes the way back. */
export function createBrowserSession({
  onRedirect,
  client: given,
  ...options
}: Partial<BrowserClientOptions> & {
  /** For routers, which do not notice `history.replaceState`. */
  onRedirect?: (returnTo: string) => unknown;
  client?: BrowserClient;
}): BrowserSession {
  const client = given ?? createBrowserClient(options as BrowserClientOptions);
  const session = createClientSession(client, {
    ...(options.fetch ? { fetch: options.fetch } : {}),
    async finish() {
      const back = await client.handleRedirect();
      if (back) await onRedirect?.(back.returnTo);
    },
  });
  return { ...session, client, getAccessToken: client.getAccessToken };
}
