# @supersolutions/super-sso-react

Super SSO for React 18 and 19.

```tsx
import { createBrowserSession, OrganizationSwitcher, SignedIn, SignedOut, SignIn, SuperSSOProvider, UserButton, useUser } from "@supersolutions/super-sso-react";
import "@supersolutions/super-sso-react/styles.css";

const session = createBrowserSession({ issuer, clientId }); // outside components

<SuperSSOProvider session={session} locale="en">
  <SignedOut><SignIn /></SignedOut>
  <SignedIn>
    <OrganizationSwitcher />
    <UserButton />
  </SignedIn>
</SuperSSOProvider>;
```

With a server (`@supersolutions/super-sso-server`), leave `session` out, and set
`basePath` if the routes are not at `/api/auth`.

Hooks: `useUser`, `useOrganization` (with `has(permission)`),
`useOrganizations`, `useSessionState`. `@supersolutions/super-sso-react/headless`
has the provider and hooks without the drawn controls. A permission check in the
page only decides what to show: check it again on your server.
