"use client";
// Sign-in components for React. With a server, they read the `/api/auth/*`
// routes; without one, pass the provider a `createBrowserSession`.
import { createElement as h, type AnchorHTMLAttributes, type DetailsHTMLAttributes, type ReactElement, type ReactNode } from "react";
import { useOrganization, useOrganizations, useSuperSSO, useUser } from "./headless.js";

export {
  SignedIn,
  SignedOut,
  SuperSSOProvider,
  useOrganization,
  useOrganizations,
  useSessionState,
  useSuperSSO,
  useUser,
  type SuperSSOProviderProps,
} from "./headless.js";
export { createBrowserSession, createRouteSession } from "@supersolutions/super-sso-client";

/** A link where there is one to follow, a button where the app has to act. */
function action(href: string | null, run: () => unknown, label: ReactNode, props: Record<string, unknown> = {}): ReactElement {
  return href === null
    ? h("button", { ...props, type: "button", onClick: () => void run() }, label)
    : h("a", { ...props, href }, label);
}

const classes = (base: string, own: unknown) => (own ? `${base} ${own}` : base);

export function SignIn({
  returnTo = "/",
  organization,
  children,
  ...props
}: { returnTo?: string; organization?: string; children?: ReactNode } & Omit<AnchorHTMLAttributes<HTMLElement>, "href">): ReactElement {
  const { session, labels } = useSuperSSO();
  const where = { returnTo, ...(organization ? { organization } : {}) };
  return action(session.signInHref(where), () => session.signIn(where), children ?? labels.signIn, {
    ...props,
    className: classes("sso-button", props.className),
  });
}

export function UserButton(props: DetailsHTMLAttributes<HTMLDetailsElement>): ReactElement | null {
  const { session, labels } = useSuperSSO();
  const { user } = useUser();
  if (!user) return null;
  return h(
    "details",
    { ...props, className: classes("sso-menu", props.className) },
    h("summary", null, user.name ?? user.email ?? user.id),
    h(
      "div",
      { className: "sso-menu-items" },
      h("a", { href: session.accountHref }, labels.account),
      action(session.signOutHref(), () => session.signOut(), labels.signOut),
    ),
  );
}

/** Lists the person's organizations; picking one signs in for it, without a prompt. */
export function OrganizationSwitcher({
  returnTo = "/",
  ...props
}: { returnTo?: string } & DetailsHTMLAttributes<HTMLDetailsElement>): ReactElement | null {
  const { session, labels } = useSuperSSO();
  const { user } = useUser();
  const { organization } = useOrganization();
  const list = useOrganizations();
  if (!user) return null;
  const current = list.find((o) => o.id === organization?.id);
  return h(
    "details",
    { ...props, className: classes("sso-menu", props.className) },
    h("summary", null, current?.name ?? labels.chooseOrganization),
    h(
      "div",
      { className: "sso-menu-items" },
      ...list.map((o) => {
        const where = { organization: o.id, returnTo };
        return action(session.signInHref(where), () => session.signIn(where), o.name, {
          key: o.id,
          "aria-current": o.id === organization?.id ? "true" : undefined,
        });
      }),
      h("a", { href: session.manageOrganizationsHref }, labels.manageOrganizations),
    ),
  );
}
