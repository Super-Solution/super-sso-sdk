// Super SSO for Svelte 5: `setSuperSSO({ issuer, clientId })` in your root
// component, then the components, or `getSuperSSO()` for the state.
import { getContext, setContext } from "svelte";
import { createBrowserSession } from "@supersolutions/super-sso-client";

export { createBrowserSession, createRouteSession } from "@supersolutions/super-sso-client";
export { default as SignedIn } from "./SignedIn.svelte";
export { default as SignedOut } from "./SignedOut.svelte";
export { default as SignIn } from "./SignIn.svelte";
export { default as UserButton } from "./UserButton.svelte";
export { default as OrganizationSwitcher } from "./OrganizationSwitcher.svelte";

const KEY = Symbol.for("super-sso");

/** A store: `$sso.user` in a component. */
export function createSuperSSO({ session: given, ...options }) {
  const session = given ?? createBrowserSession(options);
  return {
    session,
    subscribe(run) {
      run(session.getState());
      const stop = session.subscribe(() => run(session.getState()));
      // Nothing to ask while the page is drawn on a server.
      if (typeof window !== "undefined") void session.start();
      return stop;
    },
    signIn: (signInOptions) => session.signIn(signInOptions),
    signOut: () => session.signOut(),
    getAccessToken: async () => (await session.getAccessToken?.()) ?? null,
  };
}

export function setSuperSSO(options) {
  return setContext(KEY, createSuperSSO(options));
}

export function getSuperSSO() {
  const sso = getContext(KEY);
  if (!sso) throw new Error("super-sso: call setSuperSSO() in a parent component first");
  return sso;
}
