// Super SSO for Solid: `createSuperSSO({ issuer, clientId })` once, then pass it
// to `SuperSSOProvider`. The controls are drawn by super-sso-web.
import { createComponent, createContext, createEffect, createSignal, onCleanup, useContext, type Accessor } from "solid-js";
import type { JSX } from "@solidjs/web";
import { createBrowserSession, type Labels, type SessionSource, type SessionState, type SignInOptions } from "@supersolutions/super-sso-client";
import { mountOrganizationSwitcher, mountSignIn, mountUserButton, type Unmount } from "@supersolutions/super-sso-web";

export { createBrowserSession, createRouteSession } from "@supersolutions/super-sso-client";

export interface SuperSSO {
  session: SessionSource;
  state: Accessor<SessionState>;
  signIn(options?: SignInOptions): void | Promise<void>;
  signOut(): void | Promise<void>;
  /** `null` where the tokens stay on the server. */
  getAccessToken(): Promise<string | null>;
}

export type SuperSSOOptions = Partial<Parameters<typeof createBrowserSession>[0]> & { session?: SessionSource };

export function createSuperSSO({ session: given, ...options }: SuperSSOOptions): SuperSSO {
  const session = given ?? createBrowserSession(options as Parameters<typeof createBrowserSession>[0]);
  const [state, setState] = createSignal<SessionState>(session.getState(), { ownedWrite: true });
  session.subscribe(() => void setState(session.getState()));
  // Nothing to ask while the page is drawn on a server.
  if (typeof window !== "undefined") void session.start();
  return {
    session,
    state,
    signIn: (signInOptions) => session.signIn(signInOptions),
    signOut: () => session.signOut(),
    getAccessToken: async () => (await session.getAccessToken?.()) ?? null,
  };
}

const Context = createContext<SuperSSO>();

export function SuperSSOProvider(props: { sso: SuperSSO; children?: JSX.Element }): JSX.Element {
  return createComponent(Context, {
    get value() {
      return props.sso;
    },
    get children() {
      return props.children;
    },
  });
}

export function useSuperSSO(): SuperSSO {
  const sso = useContext(Context);
  if (!sso) throw new Error("super-sso: wrap your app in <SuperSSOProvider sso={createSuperSSO(...)}>");
  return sso;
}

export function SignedIn(props: { children?: JSX.Element }): JSX.Element {
  const { state } = useSuperSSO();
  const shown = () => (state().user ? props.children : null);
  return shown as unknown as JSX.Element;
}

export function SignedOut(props: { children?: JSX.Element }): JSX.Element {
  const { state } = useSuperSSO();
  const shown = () => (!state().loading && !state().user ? props.children : null);
  return shown as unknown as JSX.Element;
}

type Words = { locale?: string; labels?: Partial<Labels> };

/** One control of super-sso-web as a component: its props are the control's options. */
function control<O extends object>(mount: (element: HTMLElement, session: SessionSource, options: O) => Unmount) {
  return (props: O): JSX.Element => {
    if (typeof document === "undefined") return null as unknown as JSX.Element;
    const { session } = useSuperSSO();
    const host = document.createElement("span");
    let unmount: Unmount | undefined;
    createEffect(
      () => ({ ...props }),
      (options) => {
        unmount?.();
        unmount = mount(host, session, options);
      },
    );
    onCleanup(() => unmount?.());
    return host as unknown as JSX.Element;
  };
}

export const SignIn = control<Words & { returnTo?: string; organization?: string }>(mountSignIn);
export const UserButton = control<Words>(mountUserButton);
export const OrganizationSwitcher = control<Words & { returnTo?: string }>(mountOrganizationSwitcher);
