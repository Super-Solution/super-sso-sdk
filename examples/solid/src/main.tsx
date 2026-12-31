import {
  createSuperSSO,
  OrganizationSwitcher,
  SignedIn,
  SignedOut,
  SignIn,
  SuperSSOProvider,
  UserButton,
  useSuperSSO,
} from "@supersolutions/super-sso-solid";
import "@supersolutions/super-sso-solid/styles.css";
import { render } from "@solidjs/web";
import { config } from "./config";

const sso = createSuperSSO(config);

function Who() {
  const { state } = useSuperSSO();
  return <p id="who">{state().user?.email}</p>;
}

render(
  () => (
    <SuperSSOProvider sso={sso}>
      <SignedOut>
        <SignIn />
      </SignedOut>
      <SignedIn>
        <Who />
        <OrganizationSwitcher />
        <UserButton />
      </SignedIn>
    </SuperSSOProvider>
  ),
  document.getElementById("app")!,
);
