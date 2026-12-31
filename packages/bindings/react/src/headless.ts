"use client";
// The provider and hooks without any drawing, shared by the web and React
// Native components.
import { createContext, createElement as h, useContext, useEffect, useState, useSyncExternalStore, type ReactNode } from "react";
import { createRouteSession, labelsFor, type Labels, type OrganizationSummary, type SessionSource, type SessionState } from "@supersolutions/super-sso-client";

interface Value {
  session: SessionSource;
  labels: Labels;
}

const Context = createContext<Value | null>(null);

export interface SuperSSOProviderProps {
  children?: ReactNode;
  /** For an app with a server: where the `@supersolutions/super-sso-server` routes are. */
  basePath?: string;
  /** For an app without one: `createBrowserSession(...)`. */
  session?: SessionSource;
  /** `en` or `zh-TW`. */
  locale?: string;
  /** Replaces any of the words. */
  labels?: Partial<Labels>;
}

export function SuperSSOProvider({ children, basePath, session: given, locale, labels }: SuperSSOProviderProps) {
  const [own] = useState(() => given ?? createRouteSession(basePath ? { basePath } : {}));
  const session = given ?? own;
  useEffect(() => void session.start(), [session]);
  return h(Context.Provider, { value: { session, labels: labelsFor(locale, labels) } }, children);
}

export function useSuperSSO(): Value {
  const value = useContext(Context);
  if (!value) throw new Error("super-sso: wrap your app in <SuperSSOProvider>");
  return value;
}

// What a page drawn on the server shows before the browser has asked.
const ASKING: SessionState = { user: null, organization: null, loading: true, error: null };

export function useSessionState(): SessionState {
  const { session } = useSuperSSO();
  return useSyncExternalStore(session.subscribe, session.getState, () => ASKING);
}

export function useUser() {
  const { user, loading } = useSessionState();
  return { user, loading };
}

/** The organization this session is for, with the person's role in it. */
export function useOrganization() {
  const { organization, loading } = useSessionState();
  const has = (permission: string) => organization?.permissions.includes(permission) ?? false;
  return { organization, loading, has };
}

/** Everything the signed-in person belongs to. */
export function useOrganizations(): OrganizationSummary[] {
  const { session } = useSuperSSO();
  const { user } = useSessionState();
  const [list, setList] = useState<OrganizationSummary[]>([]);
  const id = user?.id;
  useEffect(() => {
    setList([]);
    if (id === undefined) return undefined;
    let cancelled = false;
    session.organizations().then(
      (found) => {
        if (!cancelled) setList(found);
      },
      () => {},
    );
    return () => {
      cancelled = true;
    };
  }, [session, id]);
  return list;
}

export function SignedIn({ children }: { children?: ReactNode }) {
  const { user } = useUser();
  return user ? children : null;
}

export function SignedOut({ children }: { children?: ReactNode }) {
  const { user, loading } = useUser();
  return !loading && !user ? children : null;
}
