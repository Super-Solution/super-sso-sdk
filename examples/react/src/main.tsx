import {
  createBrowserSession,
  OrganizationSwitcher,
  SignedIn,
  SignedOut,
  SignIn,
  SuperSSOProvider,
  UserButton,
  useUser,
} from "@supersolutions/super-sso-react";
import "@supersolutions/super-sso-react/styles.css";
import { createRoot } from "react-dom/client";
import { config } from "./config";

// Once, outside the components. It also finishes the sign-in at /callback.
const session = createBrowserSession(config);

function Who() {
  const { user } = useUser();
  return <p id="who">{user?.email}</p>;
}

createRoot(document.getElementById("app")!).render(
  <SuperSSOProvider session={session}>
    <SignedOut>
      <SignIn />
    </SignedOut>
    <SignedIn>
      <Who />
      <OrganizationSwitcher />
      <UserButton />
    </SignedIn>
  </SuperSSOProvider>,
);
