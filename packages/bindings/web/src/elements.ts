// The same controls as HTML elements, for a page with no framework:
// `defineElements(session)` once, then `<super-sso-user-button>` anywhere.
import type { SessionSource } from "@supersolutions/super-sso-client";
import { mountOrganizationSwitcher, mountSignIn, mountUserButton, type Unmount } from "./mount.js";

type Mount = (host: HTMLElement) => Unmount;

/** Shows its own children only to somebody signed in, or only to somebody who is not. */
const gate =
  (session: SessionSource, wanted: "in" | "out"): Mount =>
  (host) => {
    const paint = () => {
      const { user, loading } = session.getState();
      host.hidden = loading || (wanted === "in" ? !user : !!user);
    };
    const stop = session.subscribe(paint);
    paint();
    void session.start();
    return stop;
  };

const attribute = (host: HTMLElement, name: string, key: string) =>
  host.hasAttribute(name) ? { [key]: host.getAttribute(name)! } : {};

/** Registers `<super-sso-sign-in>`, `-user-button`, `-organization-switcher`, `-signed-in` and `-signed-out`. */
export function defineElements(session: SessionSource): void {
  const controls: Record<string, Mount> = {
    "super-sso-sign-in": (host) =>
      mountSignIn(host, session, {
        ...attribute(host, "locale", "locale"),
        ...attribute(host, "return-to", "returnTo"),
        ...attribute(host, "organization", "organization"),
      }),
    "super-sso-user-button": (host) => mountUserButton(host, session, attribute(host, "locale", "locale")),
    "super-sso-organization-switcher": (host) =>
      mountOrganizationSwitcher(host, session, {
        ...attribute(host, "locale", "locale"),
        ...attribute(host, "return-to", "returnTo"),
      }),
    "super-sso-signed-in": gate(session, "in"),
    "super-sso-signed-out": gate(session, "out"),
  };
  for (const [name, mount] of Object.entries(controls)) {
    if (customElements.get(name)) continue;
    customElements.define(
      name,
      class extends HTMLElement {
        #unmount: Unmount | undefined;
        connectedCallback() {
          this.#unmount = mount(this);
        }
        disconnectedCallback() {
          this.#unmount?.();
        }
      },
    );
  }
}
