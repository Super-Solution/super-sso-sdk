# @supersolutions/super-sso-core

Check Super SSO tokens on your API, offline, with the issuer's public keys. No
framework and no dependencies.

```ts
import { createVerifier, errorBody, has } from "@supersolutions/super-sso-core";

const verifier = createVerifier({ issuer, audience: clientId });

const result = await verifier.verifyHeader(request.headers.get("authorization"));
if (!result.ok) return Response.json({ error: errorBody(result.error) }, { status: 401 });
// result.token.sub, .email, .scopes, .orgId, .orgRole, .orgPermissions, .orgGroups
if (!has(result.token, { feature: "export" })) return new Response("upgrade", { status: 403 });
```

- `audience`: a token from a plain sign-in is addressed to the app's client ID. A
  token delegated for one of your resources is addressed to that resource.
- `verify` / `verifyHeader` take people's tokens only; `verifyMachine` takes a
  server calling as itself.
- `verifyApiKey({ issuer, clientId, clientSecret, key })` asks whether an API key
  is good. Server side only.
- `hashAction({ name, params })` compares what you are about to do with what was
  approved (`token.actionHash`).

## Teams and shared spaces

`principalOf(token)` is who is asking in the shape an access-control layer takes:
`owner`, `permissions` (theirs in the organization signed in to) and `spaces`
(`org:<id>`, and `group:<id>` for each of their teams). It also reads a
`superSSOAuth` session. [Super Harness](https://github.com/Super-Solution/super-harness)
takes it as it is:

```ts
createHarnessHandler(harness, {
  authorize: async (request) => {
    const result = await verifier.verifyHeader(request.headers.get("authorization"));
    return result.ok ? principalOf(result.token) : null;
  },
});
```

A delegated token is refused (`delegated_token`): it covers only what the person
approved, so what it may do in your API is yours to decide.

## How it checks

Signature, issuer, audience and expiry. The signing keys are read again every
five minutes and when an unknown one appears; while the issuer cannot be reached
the last ones are used for up to an hour.

Signatures read are EdDSA, ES256 and ML-DSA-65. The post-quantum one is checked
by the runtime, Node.js 24.7 or newer. On an older one pass
`algorithms: [mlDsa65With(verify)]` to `createVerifier` or `superSSOAuth`, with
the function of a library. Without either, such a token is answered
`unsupported_key` and the others work as before.
