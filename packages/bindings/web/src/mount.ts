// The sign-in controls drawn on plain DOM. The Vue, Svelte and Solid packages
// draw with these; React and React Native render the same things their own way.
import { labelsFor, type Labels, type OrganizationSummary, type SessionSource, type SessionState } from "@supersolutions/super-sso-client";

export interface MountOptions {
  /** `en` or `zh-TW`. */
  locale?: string;
  /** Replaces any of the words. */
  labels?: Partial<Labels>;
  /** Added to the root element. */
  class?: string;
}

export interface SignInMountOptions extends MountOptions {
  returnTo?: string;
  organization?: string;
}

export interface SwitcherMountOptions extends MountOptions {
  returnTo?: string;
}

/** Takes the control off the page again. */
export type Unmount = () => void;

function element<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attributes: Record<string, string | undefined> = {},
  ...children: (Node | string)[]
): HTMLElementTagNameMap[K] {
  const made = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) if (value !== undefined) made.setAttribute(name, value);
  made.append(...children);
  return made;
}

const classes = (...names: (string | undefined)[]) => names.filter(Boolean).join(" ");

/** A link where there is one to follow, a button where the app has to act. */
function action(label: string, href: string | null, run: () => unknown, attributes: Record<string, string | undefined> = {}) {
  if (href !== null) return element("a", { ...attributes, href }, label);
  const button = element("button", { ...attributes, type: "button" }, label);
  button.addEventListener("click", () => void run());
  return button;
}

/** Redraws on every change of the session, from now until unmounted. */
function follow(container: HTMLElement, session: SessionSource, draw: (state: SessionState) => Node | null): Unmount {
  const paint = () => {
    const node = draw(session.getState());
    container.replaceChildren(...(node ? [node] : []));
  };
  const stop = session.subscribe(paint);
  paint();
  void session.start();
  return () => {
    stop();
    container.replaceChildren();
  };
}

/** A way to sign in, shown to somebody who is not. */
export function mountSignIn(container: HTMLElement, session: SessionSource, options: SignInMountOptions = {}): Unmount {
  const words = labelsFor(options.locale, options.labels);
  const where = {
    ...(options.returnTo ? { returnTo: options.returnTo } : {}),
    ...(options.organization ? { organization: options.organization } : {}),
  };
  return follow(container, session, ({ user, loading }) =>
    loading || user
      ? null
      : action(words.signIn, session.signInHref(where), () => session.signIn(where), {
          class: classes("sso-button", options.class),
        }),
  );
}

/** The signed-in person, with their account page and the way out. */
export function mountUserButton(container: HTMLElement, session: SessionSource, options: MountOptions = {}): Unmount {
  const words = labelsFor(options.locale, options.labels);
  return follow(container, session, ({ user }) =>
    user
      ? element(
          "details",
          { class: classes("sso-menu", options.class) },
          element("summary", {}, user.name ?? user.email ?? user.id),
          element(
            "div",
            { class: "sso-menu-items" },
            element("a", { href: session.accountHref }, words.account),
            action(words.signOut, session.signOutHref(), () => session.signOut()),
          ),
        )
      : null,
  );
}

/** Lists the person's organizations; picking one signs in for it. */
export function mountOrganizationSwitcher(
  container: HTMLElement,
  session: SessionSource,
  options: SwitcherMountOptions = {},
): Unmount {
  const words = labelsFor(options.locale, options.labels);
  let list: OrganizationSummary[] = [];
  let askedFor: string | null = null;
  let mounted = true;

  const draw = ({ user, organization }: SessionState): Node | null => {
    if (!user) {
      askedFor = null;
      list = [];
      return null;
    }
    if (askedFor !== user.id) {
      askedFor = user.id;
      void session.organizations().then(
        (found) => {
          if (!mounted || askedFor !== user.id) return;
          list = found;
          const open = container.querySelector("details")?.open ?? false;
          const next = draw(session.getState());
          if (next instanceof HTMLDetailsElement) next.open = open;
          container.replaceChildren(...(next ? [next] : []));
        },
        () => {},
      );
    }
    const current = list.find((o) => o.id === organization?.id);
    return element(
      "details",
      { class: classes("sso-menu", options.class) },
      element("summary", {}, current?.name ?? words.chooseOrganization),
      element(
        "div",
        { class: "sso-menu-items" },
        ...list.map((o) => {
          const where = { organization: o.id, ...(options.returnTo ? { returnTo: options.returnTo } : {}) };
          return action(o.name, session.signInHref(where), () => session.signIn(where), {
            "aria-current": o.id === organization?.id ? "true" : undefined,
          });
        }),
        element("a", { href: session.manageOrganizationsHref }, words.manageOrganizations),
      ),
    );
  };

  const unmount = follow(container, session, draw);
  return () => {
    mounted = false;
    unmount();
  };
}
