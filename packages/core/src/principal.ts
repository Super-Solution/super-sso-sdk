// Who is asking, in the shape an access-control layer takes: an id, what they may
// do and what they share. Super Harness reads it as it is.
import { TokenError } from "./issuer.js";
import type { VerifiedToken } from "./verify.js";

export interface Principal {
  /** The user's id. */
  owner: string;
  /** Their permissions in the organization signed in to. */
  permissions: string[];
  /** `org:<id>` for the organization, `group:<id>` for each team they are in there. */
  spaces: string[];
}

/** A verified access token, or the session a server keeps for a signed-in browser. */
export type PrincipalSource =
  | Pick<VerifiedToken, "sub" | "orgId" | "orgPermissions" | "orgGroups" | "delegationId">
  | { user: { id: string }; organization: { id: string; permissions: string[]; groups?: string[] } | null };

/**
 * Refuses a delegated token: it covers only what the person approved, so what it
 * may do here is for your API to decide, not everything the person may.
 */
export function principalOf(from: PrincipalSource): Principal {
  if ("user" in from) {
    const { user, organization } = from;
    return principal(user.id, organization?.id, organization?.permissions, organization?.groups);
  }
  if (from.delegationId) throw new TokenError("delegated_token");
  return principal(from.sub, from.orgId, from.orgPermissions, from.orgGroups);
}

function principal(owner: string, org?: string, permissions: string[] = [], groups: string[] = []): Principal {
  // Without an id there is no person, and an ownerless caller can mean "everything".
  if (!owner) throw new TokenError("no_subject");
  return {
    owner,
    permissions: org ? [...permissions] : [],
    spaces: org ? [`org:${org}`, ...groups.map((group) => `group:${group}`)] : [],
  };
}
