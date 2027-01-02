// Check the access token on a request to your API, offline.
import type { SignatureAlgorithm } from "./algorithms.js";
import { sha256, toBase64Url } from "./encoding.js";
import { createIssuer, TokenError } from "./issuer.js";

export interface Entitlement {
  plan: string;
  features: string[];
}

export interface VerifiedToken {
  /** The user the request is for. */
  sub: string;
  scopes: string[];
  /** The app or agent holding the token. */
  clientId: string;
  email?: string;
  /** The user's public metadata, when the token carries any. */
  publicMetadata?: Record<string, unknown>;
  /** The organization the sign-in was for, with the user's role there. */
  orgId?: string;
  orgRole?: string;
  orgPermissions?: string[];
  /** Ids of the teams they are in there. */
  orgGroups?: string[];
  /** What the person subscribes to, in projects with plans. */
  billing?: Entitlement;
  /** The same for the organization signed in to. */
  orgBilling?: Entitlement;
  /** Set when an agent is acting for the user. */
  actor?: string;
  delegationId?: string;
  /** When set, the delegation covers only these objects. */
  resourceIds?: string[];
  /** "action" when the user approved one operation rather than a standing grant. */
  delegationKind?: "standing" | "action";
  /** The `hashAction` of the one operation that was approved. */
  actionHash?: string;
}

export interface MachineToken {
  clientId: string;
  scopes: string[];
  /** Registered as an Agent: it decides for itself what to do. */
  agent: boolean;
}

export type VerifyResult = { ok: true; token: VerifiedToken } | { ok: false; error: string };

export interface Verifier {
  verify(token: string): Promise<VerifiedToken>;
  verifyHeader(header: string | null | undefined): Promise<VerifyResult>;
  /** A server calling as itself. `verify` refuses these. */
  verifyMachine(token: string): Promise<MachineToken>;
}

export interface VerifierOptions {
  issuer: string;
  /** Your API's URL, or several. */
  audience: string | string[];
  fetch?: typeof fetch;
  /** Yours are tried before the built-in ones. */
  algorithms?: SignatureAlgorithm[];
}

export type ApiKeyResult =
  | { ok: false }
  | { ok: true; keyId: string; userId?: string; orgId?: string; scopes: string[] };

/**
 * Hash an operation the way Super SSO does, for comparison with a token's
 * `actionHash`. Build it from what is about to be executed, never from what the
 * caller says was approved.
 *
 * @param {{ name: string, params?: Record<string, string | number | boolean> }} action
 */
export async function hashAction({
  name,
  params = {},
}: {
  name: string;
  params?: Record<string, string | number | boolean>;
}): Promise<string> {
  if (typeof name !== "string" || !name) throw new TypeError("super-sso: an action needs a name");
  // Written pair by pair: an object literal would move integer-like keys first.
  const pairs = Object.keys(params)
    .sort()
    .map((key) => {
      const value = params[key];
      const ok =
        typeof value === "boolean" ||
        (typeof value === "string" && (value as string & { isWellFormed(): boolean }).isWellFormed()) ||
        Number.isSafeInteger(value);
      if (!ok) throw new TypeError(`super-sso: param "${key}" must be a string, boolean or integer`);
      return `${JSON.stringify(key)}:${JSON.stringify(value)}`;
    });
  return toBase64Url(await sha256(`{"name":${JSON.stringify(name)},"params":{${pairs.join(",")}}}`));
}

/**
 * Ask whether an API key is good, and whose it is. Server side only: it needs
 * the app's client secret.
 */
export async function verifyApiKey({
  issuer,
  clientId,
  clientSecret,
  key,
  fetch: fetcher = (...args) => globalThis.fetch(...args),
}: {
  issuer: string;
  clientId: string;
  clientSecret: string;
  key: string;
  fetch?: typeof fetch;
}): Promise<ApiKeyResult> {
  const response = await fetcher(`${issuer.replace(/\/$/, "")}/api-keys/verify`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: clientId, client_secret: clientSecret, key }),
  });
  if (!response.ok) throw new Error(`could not check the API key (${response.status})`);
  const answer: any = await response.json();
  if (!answer.active) return { ok: false };
  return {
    ok: true,
    keyId: answer.id,
    userId: answer.user_id ?? undefined,
    orgId: answer.organization_id ?? undefined,
    scopes: answer.scopes,
  };
}

/**
 * Whether a verified token's subscription covers this. Both `plan` and
 * `feature` must hold when both are given; `org` asks about the organization.
 */
export function has(
  token: { billing?: Entitlement; orgBilling?: Entitlement },
  { plan, feature, org = false }: { plan?: string; feature?: string; org?: boolean } = {},
): boolean {
  const held = org ? token.orgBilling : token.billing;
  if (!held || (plan === undefined && feature === undefined)) return false;
  return (
    (plan === undefined || held.plan === plan) &&
    (feature === undefined || (held.features ?? []).includes(feature))
  );
}

export function createVerifier({ issuer, audience, fetch, algorithms }: VerifierOptions): Verifier {
  const audiences = (Array.isArray(audience) ? audience : [audience]).filter(Boolean);
  if (audiences.length === 0) throw new Error("super-sso: `audience` is required (your API's URL)");
  const source = createIssuer(issuer, fetch, algorithms);

  async function verify(token: string): Promise<VerifiedToken> {
    const { header, claims } = await source.verifyJwt(token, audiences);
    // Only access tokens: an id_token is signed by the same key and names the
    // app as its audience, and must never pass as permission to call an API.
    const delegated = header.typ === "at+jwt" && claims.typ === "delegated";
    if (!delegated && claims.typ !== "access") throw new TokenError("not_an_access_token");
    // A sender-constrained token is only good with a proof this verifier does
    // not check, so accepting it would silently drop the constraint.
    if (claims.cnf) throw new TokenError("proof_of_possession_required");
    return {
      sub: claims.sub,
      scopes: String(claims.scope ?? "").split(" ").filter(Boolean),
      clientId: delegated ? claims.client_id : [claims.aud].flat()[0],
      ...(claims.email ? { email: claims.email } : {}),
      ...(claims.public_metadata ? { publicMetadata: claims.public_metadata } : {}),
      ...(claims.org_id
        ? {
            orgId: claims.org_id,
            orgRole: claims.org_role,
            orgPermissions: claims.org_permissions ?? [],
            orgGroups: claims.org_groups ?? [],
          }
        : {}),
      // What the person, and the organization signed in to, subscribe to.
      ...(claims.billing ? { billing: claims.billing } : {}),
      ...(claims.org_billing ? { orgBilling: claims.org_billing } : {}),
      // Also on a plain sign-in when the developer is signed in as the person.
      ...(claims.act?.sub ? { actor: claims.act.sub } : {}),
      ...(delegated ? { delegationId: claims.delegation_id } : {}),
      ...(delegated && claims.delegation_kind ? { delegationKind: claims.delegation_kind } : {}),
      ...(claims.action_hash ? { actionHash: claims.action_hash } : {}),
      ...(claims.resource_ids ? { resourceIds: claims.resource_ids } : {}),
    };
  }

  /**
   * A server calling as itself (the client credentials grant). Kept apart from
   * `verify`, so an API written for people never takes a machine for one.
   */
  async function verifyMachine(token: string): Promise<MachineToken> {
    const { header, claims } = await source.verifyJwt(token, audiences);
    if (header.typ !== "at+jwt" || claims.typ !== "machine") throw new TokenError("not_a_machine_token");
    if (claims.cnf) throw new TokenError("proof_of_possession_required");
    return {
      clientId: claims.client_id,
      scopes: String(claims.scope ?? "").split(" ").filter(Boolean),
      // Registered as an Agent: it decides for itself what to do.
      agent: claims.agent === true,
    };
  }

  /** `header` is the `Authorization` header. */
  async function verifyHeader(header: string | null | undefined): Promise<VerifyResult> {
    const match = /^Bearer +([^ ]+)$/i.exec(header ?? "");
    if (!match) return { ok: false, error: "missing_token" };
    try {
      return { ok: true, token: await verify(match[1]!) };
    } catch (error) {
      // A token problem is the caller's; failing to reach the issuer is not.
      if (error instanceof TokenError) return { ok: false, error: error.code };
      throw error;
    }
  }

  return { verify, verifyHeader, verifyMachine };
}
