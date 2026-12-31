// Super SSO for React Native: `createNativeSession(...)`, then pass it to
// `<SuperSSOProvider session={...}>`.
import { createClientSession, type SessionSource } from "@supersolutions/super-sso-client";
import { createNativeClient, type NativeClient, type NativeClientOptions } from "./native.js";

export { createNativeClient, secureStorage, SignInError, type NativeClient, type NativeClientOptions, type WebBrowserModule } from "./native.js";
export { OrganizationSwitcher, SignIn, UserButton, type Looks } from "./components.js";
export {
  SignedIn,
  SignedOut,
  SuperSSOProvider,
  useOrganization,
  useOrganizations,
  useSessionState,
  useSuperSSO,
  useUser,
} from "@supersolutions/super-sso-react/headless";

export type NativeSession = SessionSource & { client: NativeClient; getAccessToken(): Promise<string | null> };

export function createNativeSession(options: NativeClientOptions & { client?: NativeClient }): NativeSession {
  const client = options.client ?? createNativeClient(options);
  const session = createClientSession(client, options.fetch ? { fetch: options.fetch } : {});
  return { ...session, client, getAccessToken: client.getAccessToken };
}
