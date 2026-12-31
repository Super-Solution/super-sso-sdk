# @supersolutions/super-sso-server

Sign-in for an app with a server. Tokens stay on the server; the browser holds an
encrypted cookie. Written against the web `Request` and `Response`, so it serves
Next.js, SvelteKit, Nuxt, Astro, Remix, Hono, Bun, Deno and Workers.

```ts
import { superSSOAuth } from "@supersolutions/super-sso-server";

export const auth = superSSOAuth({
  issuer: process.env.SUPER_SSO_ISSUER!,
  clientId: process.env.SUPER_SSO_CLIENT_ID!,
  clientSecret: process.env.SUPER_SSO_CLIENT_SECRET,
  cookieSecret: process.env.SUPER_SSO_COOKIE_SECRET!, // 32 characters or more
  baseUrl: process.env.APP_URL!,
});
```

Give `GET` and `POST` on `/api/auth/*` to `auth.handler`:

```ts
// Next.js: app/api/auth/[...sso]/route.ts
export const GET = auth.handler;
export const POST = auth.handler;
```

| Route | Does |
|---|---|
| `login?returnTo=&organization=` | starts sign-in; renews silently when still signed in |
| `callback` | finishes it (register `<baseUrl>/api/auth/callback`) |
| `logout` | ends both sessions |
| `me`, `organizations` | what the page components read |
| `account`, `manage-organizations` | the hosted pages |

`auth.getSession(request)` gives `{ user, organization, accessToken, expiresAt }`
or `null`; `auth.getOrganizations(request)` lists what the person belongs to.
