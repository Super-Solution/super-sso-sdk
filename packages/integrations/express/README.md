# @supersolutions/super-sso-express

Refuse requests to your API without a good Super SSO access token.

```ts
import { requireAuth } from "@supersolutions/super-sso-express";

app.use("/api", requireAuth({ issuer, audience: clientId, scopes: [] }));
// req.auth is the verified token
```

A missing or bad token gets `401`, a missing scope `403`, both with a
`WWW-Authenticate` header. Pass `verifier` to reuse one from
`@supersolutions/super-sso-core`.
