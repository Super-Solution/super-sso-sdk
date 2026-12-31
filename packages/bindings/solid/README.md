# @supersolutions/super-sso-solid

Super SSO for Solid 2.

```tsx
import { createSuperSSO, SignedIn, SignedOut, SignIn, SuperSSOProvider, UserButton } from "@supersolutions/super-sso-solid";
import "@supersolutions/super-sso-solid/styles.css";

const sso = createSuperSSO({ issuer, clientId });

<SuperSSOProvider sso={sso}>
  <SignedOut><SignIn /></SignedOut>
  <SignedIn><UserButton /></SignedIn>
</SuperSSOProvider>;
```

`useSuperSSO().state()` gives `{ user, organization, loading, error }`. With a server, pass `session: createRouteSession()` to use the routes of `@supersolutions/super-sso-server` instead.
