// No framework: register the elements once, then write HTML.
import { createBrowserSession, defineElements } from "@supersolutions/super-sso-web";
import "@supersolutions/super-sso-web/styles.css";
import { config } from "./config";

const session = createBrowserSession(config);
defineElements(session);

document.getElementById("app")!.innerHTML = `
  <super-sso-signed-out><super-sso-sign-in></super-sso-sign-in></super-sso-signed-out>
  <super-sso-signed-in>
    <p id="who"></p>
    <super-sso-organization-switcher></super-sso-organization-switcher>
    <super-sso-user-button></super-sso-user-button>
  </super-sso-signed-in>
`;

session.subscribe(() => {
  document.getElementById("who")!.textContent = session.getState().user?.email ?? "";
});
