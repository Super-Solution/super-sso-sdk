# @supersolutions/super-sso-client

Sign-in without any drawing: authorization code with PKCE, refresh tokens spent
one at a time, and the `SessionSource` that every component package draws from.
Install a framework package instead unless you are building your own controls.

```ts
import { createBrowserSession } from "@supersolutions/super-sso-client";

const session = createBrowserSession({ issuer, clientId });
session.subscribe(() => render(session.getState())); // { user, organization, loading, error }
await session.start(); // also finishes the sign-in at /callback

session.signIn();
session.signOut();
const token = await session.getAccessToken();
```

`createRouteSession({ basePath })` is the same over a server's cookie, and
`createAuthClient` is the flow with your own storage and crypto.
