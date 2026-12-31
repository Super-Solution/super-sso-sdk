# @supersolutions/super-sso-web

The sign-in controls on plain DOM, for pages without a framework.

```ts
import { createBrowserSession, defineElements } from "@supersolutions/super-sso-web";
import "@supersolutions/super-sso-web/styles.css";

defineElements(createBrowserSession({ issuer, clientId }));
```

```html
<super-sso-signed-out><super-sso-sign-in locale="zh-TW"></super-sso-sign-in></super-sso-signed-out>
<super-sso-signed-in>
  <super-sso-organization-switcher></super-sso-organization-switcher>
  <super-sso-user-button></super-sso-user-button>
</super-sso-signed-in>
```

`mountSignIn`, `mountUserButton` and `mountOrganizationSwitcher` put the same
controls in an element of yours and return a function that removes them.

Change the look with the `--sso-accent`, `--sso-accent-text`, `--sso-surface`,
`--sso-text`, `--sso-border`, `--sso-hover` and `--sso-radius` variables, or
leave the style sheet out and style `.sso-button`, `.sso-menu` and
`.sso-menu-items` yourself.
