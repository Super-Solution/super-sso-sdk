import type { Component, Snippet } from "svelte";
import type { Labels, SessionSource, SessionState, SessionUser, SignInOptions, createBrowserSession } from "@supersolutions/super-sso-client";

export { createBrowserSession, createRouteSession } from "@supersolutions/super-sso-client";

export interface SuperSSOStore {
  session: SessionSource;
  subscribe(run: (state: SessionState) => void): () => void;
  signIn(options?: SignInOptions): void | Promise<void>;
  signOut(): void | Promise<void>;
  /** `null` where the tokens stay on the server. */
  getAccessToken(): Promise<string | null>;
}

export type SuperSSOOptions = Partial<Parameters<typeof createBrowserSession>[0]> & { session?: SessionSource };

export function createSuperSSO(options: SuperSSOOptions): SuperSSOStore;
export function setSuperSSO(options: SuperSSOOptions): SuperSSOStore;
export function getSuperSSO(): SuperSSOStore;

type Words = { locale?: string; labels?: Partial<Labels> };

export const SignedIn: Component<{ children?: Snippet<[SessionUser]> }>;
export const SignedOut: Component<{ children?: Snippet }>;
export const SignIn: Component<Words & { returnTo?: string; organization?: string }>;
export const UserButton: Component<Words>;
export const OrganizationSwitcher: Component<Words & { returnTo?: string }>;
