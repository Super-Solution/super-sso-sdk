// Sign-in for a single-page app with no server of its own. With a server,
// prefer `@supersolutions/super-sso-server`: tokens then never reach the browser.
import { safeReturnTo } from "@supersolutions/super-sso-core";
import { createAuthClient, parseQuery, type AuthClient, type AuthClientOptions, type ClientUser, type TokenStorage } from "./client.js";

export interface BrowserClient extends Omit<AuthClient, "signOut"> {
  signIn(options?: { returnTo?: string; organization?: string }): Promise<void>;
  handleRedirect(): Promise<{ user: ClientUser; returnTo: string } | null>;
  signOut(options?: { returnTo?: string }): Promise<void>;
}

export type BrowserClientOptions = Omit<AuthClientOptions, "redirectUri" | "storage"> &
  Partial<Pick<AuthClientOptions, "redirectUri" | "storage">>;

export function createBrowserClient({ redirectUri, storage, ...options }: BrowserClientOptions): BrowserClient {
  const keep: TokenStorage = storage ?? {
    get: (key) => localStorage.getItem(key),
    set: (key, value) => localStorage.setItem(key, value),
    remove: (key) => localStorage.removeItem(key),
  };
  // A server render builds the session too, where there is no `location`. Nothing
  // signs in there, so the address only has to be filled in the browser.
  const redirect = redirectUri ?? (globalThis.location ? `${location.origin}/callback` : "/callback");
  const client = createAuthClient({
    ...options,
    redirectUri: redirect,
    storage: keep,
    // Tabs share the refresh token, so they take turns spending it.
    lock: <T>(work: () => Promise<T>): Promise<T> =>
      globalThis.navigator?.locks
        ? (navigator.locks.request(`super-sso.${options.clientId}`, work) as Promise<T>)
        : work(),
  });

  return {
    ...client,
    /** Leave for the sign-in page, and come back to where the person was. */
    async signIn({ returnTo = location.pathname + location.search, organization } = {}) {
      location.assign(await client.authorizationUrl({ returnTo, ...(organization ? { organization } : {}) }));
    },
    /** Call once when the app starts. Does nothing unless this is the way back
     *  from the sign-in page. */
    async handleRedirect() {
      const here = new URL(location.href);
      const back = new URL(redirect);
      const answer = parseQuery(location.href);
      if (here.origin !== back.origin || here.pathname !== back.pathname) return null;
      if (!answer.state || !(answer.code || answer.error)) return null;
      try {
        const done = await client.completeSignIn(location.href);
        const returnTo = safeReturnTo(done.returnTo);
        history.replaceState(null, "", returnTo);
        return { user: done.user, returnTo };
      } catch (error) {
        history.replaceState(null, "", back.pathname);
        throw error;
      }
    },
    async signOut({ returnTo = `${location.origin}/` } = {}) {
      const address = await client.signOut({ returnTo });
      location.assign(address ?? returnTo);
    },
  };
}
