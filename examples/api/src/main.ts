// Your own API. It checks the access token offline, with the issuer's public
// keys. The token a signed-in app sends is addressed to that app, so the
// audience here is the app's client ID.
import { requireAuth } from "@supersolutions/super-sso-express";
import express from "express";

const env = process.env;

function setting(name: string): string {
  const value = env[name];
  if (!value) throw new Error(`${name} is not set: run \`super-sso init\` in this folder, see the README`);
  return value;
}
const app = express();

app.use(
  "/api",
  requireAuth({
    issuer: setting("SUPER_SSO_ISSUER"),
    audience: setting("SUPER_SSO_CLIENT_ID"),
  }),
);

app.get("/api/me", (req, res) => {
  const { auth } = req as typeof req & { auth: { sub: string; email?: string } };
  res.json({ id: auth.sub, email: auth.email });
});

const port = Number(env.PORT ?? 3001);
app.listen(port, () => console.log(`http://localhost:${port}`));
