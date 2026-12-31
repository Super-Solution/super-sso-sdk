// A server-rendered app. The browser only ever holds an encrypted cookie;
// the tokens stay here. `super-sso init` writes the settings to .env.local.
import { serve } from "@hono/node-server";
import { superSSOAuth } from "@supersolutions/super-sso-server";
import { Hono } from "hono";

const env = process.env;

function setting(name: string): string {
  const value = env[name];
  if (!value) throw new Error(`${name} is not set: run \`super-sso init\` in this folder, see the README`);
  return value;
}
const port = Number(env.PORT ?? 3000);

const auth = superSSOAuth({
  issuer: setting("SUPER_SSO_ISSUER"),
  clientId: setting("SUPER_SSO_CLIENT_ID"),
  clientSecret: env.SUPER_SSO_CLIENT_SECRET,
  cookieSecret: setting("SUPER_SSO_COOKIE_SECRET"),
  baseUrl: env.APP_URL ?? `http://localhost:${port}`,
});

const app = new Hono();

app.all("/api/auth/*", (c) => auth.handler(c.req.raw));

const escape = (text: string) => text.replace(/[&<>"]/g, (c) => `&#${c.charCodeAt(0)};`);

app.get("/", async (c) => {
  const session = await auth.getSession(c.req.raw);
  return c.html(
    session
      ? `<p id="who">${escape(session.user.email)}</p><a href="/api/auth/logout">Sign out</a>`
      : `<a href="/api/auth/login">Sign in</a>`,
  );
});

serve({ fetch: app.fetch, port }, () => console.log(`http://localhost:${port}`));
