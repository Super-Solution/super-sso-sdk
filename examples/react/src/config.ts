// Where to sign in. `super-sso init` writes both to .env.local (see the README).
function setting(name: string): string {
  const value = import.meta.env[name];
  if (!value) throw new Error(`${name} is not set: run \`super-sso init\` in this folder, see the README`);
  return value;
}

export const config = {
  issuer: setting("SUPER_SSO_ISSUER"),
  clientId: setting("SUPER_SSO_CLIENT_ID"),
};
