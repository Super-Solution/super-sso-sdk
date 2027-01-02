// Every error this SDK raises or answers with: what happened, and what to do
// next. The `code` is stable; the words may improve.

export interface ErrorBody {
  code: string;
  message: string;
  hint: string;
}

const ERRORS: Record<string, [message: string, hint: string]> = {
  missing_token: ["No bearer token was sent.", "Send `Authorization: Bearer <access token>`."],
  malformed_token: ["The token is not a JWT.", "Send the access token exactly as the issuer gave it."],
  unsupported_token: ["The token is signed in a way this SDK does not accept.", "Use a token from your Super SSO issuer. For a new algorithm, pass it in `algorithms`."],
  unsupported_key: ["The issuer's key for this token cannot be used here.", "Pass the key's algorithm in `algorithms`, or update the SDK."],
  unknown_key: ["The token names a key the issuer does not publish.", "Check that `issuer` is the one that signed it, then get a new token."],
  bad_signature: ["The token's signature does not match.", "Get a new token from the issuer; do not edit tokens."],
  wrong_issuer: ["The token or answer is from a different issuer.", "Set `issuer` (SUPER_SSO_ISSUER) to the address the issuer publishes."],
  wrong_audience: ["The token was made for a different application.", "Set `audience` to this API, or ask for a token for it."],
  token_expired: ["The token has expired.", "Get a new token (sign in again or refresh)."],
  token_not_yet_valid: ["The token is not valid yet.", "Check the clock of this machine."],
  not_an_access_token: ["This is not an access token for a person.", "Send the access token, not the id token. For a machine token use `verifyMachine`."],
  not_a_machine_token: ["This is not a machine token.", "Get one with client credentials, or use `verify` for a person's token."],
  proof_of_possession_required: ["The token is bound to a key, so it cannot be used as a bearer token.", "Use an unbound access token, or verify the proof with the Go verifier."],
  no_subject: ["The token names nobody.", "Use an access token of a signed-in person; check machine tokens with `verifyMachine`."],
  delegated_token: ["A delegated token is not the person's own sign-in.", "Check its scopes and `resourceIds`, and decide what it may do here."],
  insufficient_scope: ["The token lacks a scope this route needs.", "Ask for the scope at sign-in, and check the app is allowed to have it."],
  invalid_token: ["The token was refused.", "Get a new token from the issuer."],
  unauthorized: ["This route needs a valid token.", "Send `Authorization: Bearer <access token>`."],
  invalid_state: ["The sign-in answer does not match a sign-in started here.", "Start signing in again."],
  wrong_nonce: ["The sign-in answer belongs to another sign-in.", "Start signing in again."],
  missing_code: ["The sign-in answer has no authorization code.", "Start signing in again."],
  wrong_token: ["The id token is not for this app.", "Check `issuer` and `clientId`."],
  discovery_failed: ["The issuer's discovery document could not be read.", "Check `issuer` and that it is reachable: <issuer>/.well-known/openid-configuration."],
  token_exchange_failed: ["The issuer refused to exchange the code for tokens.", "Check `clientId`, the client secret and that the redirect URL is registered."],
  access_denied: ["Sign-in was refused.", "Try again with an account that may use this app."],
  signed_out: ["Nobody is signed in.", "Send the person to the login route."],
  not_found: ["There is no such route here.", "Use login, callback, logout, me, organizations, account or manage-organizations."],
};

/** The body of an error answer: `{"error": errorBody(code)}`. */
export function errorBody(code: string): ErrorBody {
  const [message, hint] = Object.hasOwn(ERRORS, code)
    ? ERRORS[code]!
    : ["The request was refused.", "Look the code up in the issuer's documentation, then start again."];
  return { code, message, hint };
}
