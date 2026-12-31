// Vue 3: `app.use(createSuperSSO({ issuer, clientId }))`, then `useSuperSSO()`
// and the components. With a server, pass `session: createRouteSession()`.
import { defineComponent, h, inject, onBeforeUnmount, onMounted, readonly, ref, shallowReactive, watch, type App, type InjectionKey, type PropType } from "vue";
import { createBrowserSession, type Labels, type SessionSource, type SessionState, type SignInOptions } from "@supersolutions/super-sso-client";
import { mountOrganizationSwitcher, mountSignIn, mountUserButton, type Unmount } from "@supersolutions/super-sso-web";

export { createBrowserSession, createRouteSession } from "@supersolutions/super-sso-client";

export interface SuperSSO {
  state: Readonly<SessionState>;
  ready: Promise<void>;
  session: SessionSource;
  signIn(options?: SignInOptions): void | Promise<void>;
  signOut(): void | Promise<void>;
  /** `null` where the tokens stay on the server. */
  getAccessToken(): Promise<string | null>;
}

export type SuperSSOOptions = Partial<Parameters<typeof createBrowserSession>[0]> & {
  session?: SessionSource;
};

const KEY = Symbol.for("super-sso") as InjectionKey<SuperSSO>;

export function createSuperSSO({ session: given, ...options }: SuperSSOOptions): SuperSSO & { install(app: App): void } {
  const session = given ?? createBrowserSession(options as Parameters<typeof createBrowserSession>[0]);
  const state = shallowReactive<SessionState>({ ...session.getState() });
  session.subscribe(() => Object.assign(state, session.getState()));
  const ready = session.start();
  const api: SuperSSO = {
    state: readonly(state) as Readonly<SessionState>,
    ready,
    session,
    signIn: (signInOptions) => session.signIn(signInOptions),
    signOut: () => session.signOut(),
    getAccessToken: async () => (await session.getAccessToken?.()) ?? null,
  };
  return {
    ...api,
    install(app) {
      app.provide(KEY, api);
    },
  };
}

export function useSuperSSO(): SuperSSO {
  const api = inject(KEY, null);
  if (!api) throw new Error("super-sso: add createSuperSSO() to the app first");
  return api;
}

export const SignedIn = defineComponent({
  name: "SuperSSOSignedIn",
  setup(_, { slots }) {
    const { state } = useSuperSSO();
    return () => (state.user ? slots.default?.({ user: state.user }) : null);
  },
});

export const SignedOut = defineComponent({
  name: "SuperSSOSignedOut",
  setup(_, { slots }) {
    const { state } = useSuperSSO();
    return () => (!state.loading && !state.user ? slots.default?.() : null);
  },
});

const common = {
  locale: String,
  labels: Object as PropType<Partial<Labels>>,
};

/** One control of super-sso-web as a component: its props are the control's options. */
function control(
  name: string,
  props: Record<string, any>,
  mount: (element: HTMLElement, session: SessionSource, options: any) => Unmount,
) {
  return defineComponent({
    name,
    props,
    setup(own: Record<string, unknown>) {
      const { session } = useSuperSSO();
      const host = ref<HTMLElement>();
      let unmount: Unmount | undefined;
      const draw = () => {
        unmount?.();
        const options = Object.fromEntries(Object.entries(own).filter(([, value]) => value !== undefined));
        unmount = mount(host.value!, session, options);
      };
      onMounted(draw);
      watch(() => ({ ...own }), draw, { flush: "post" });
      onBeforeUnmount(() => unmount?.());
      return () => h("span", { ref: host });
    },
  });
}

export const SignIn = control("SuperSSOSignIn", { ...common, returnTo: String, organization: String }, mountSignIn);
export const UserButton = control("SuperSSOUserButton", common, mountUserButton);
export const OrganizationSwitcher = control("SuperSSOOrganizationSwitcher", { ...common, returnTo: String }, mountOrganizationSwitcher);
