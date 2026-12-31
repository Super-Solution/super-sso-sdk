package ssoverify

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

// DelegatedPrincipal is a person, and the Agent or application acting for them.
//
// Permissions are what the person delegated. They are not enough on their own:
// intersect them with what UserID may do in your service right now, and when
// ResourceIDs is not empty, refuse every object that is not listed.
type DelegatedPrincipal struct {
	UserID string
	// Actor is who is calling ("client:<id>" or "agent:<uuid>"). ActorChain
	// lists it followed by whoever handed the grant on to it.
	Actor      string
	ActorChain []string
	// ActorName is what that application or Agent calls itself. It is for
	// logs and screens; never authorize anything by it.
	ActorName    string
	ClientID     string
	OrgID        string
	DelegationID string
	Permissions  []string
	ResourceIDs  []string
	// BindingMessage is the caller's own description. Never authorize by it.
	BindingMessage string
	// Kind is "standing", or "action" for one approved operation. It is empty
	// on tokens from an issuer that predates it.
	Kind string
	// ActionHash is the HashAction of the one operation that was approved.
	// Compare it, then spend it at the issuer's /actions/consume.
	ActionHash string
	Audience   string
	TokenID    string
	// KeyThumbprint is set when the token is bound to the caller's key.
	KeyThumbprint string
	IssuedAt      time.Time
	ExpiresAt     time.Time
}

// Allows reports whether permission was delegated.
func (p DelegatedPrincipal) Allows(permission string) bool {
	for _, have := range p.Permissions {
		if have == permission {
			return true
		}
	}
	return false
}

// AllowsResource reports whether the delegation reaches the object id.
func (p DelegatedPrincipal) AllowsResource(id string) bool {
	if len(p.ResourceIDs) == 0 {
		return true
	}
	for _, have := range p.ResourceIDs {
		if have == id {
			return true
		}
	}
	return false
}

type actClaim struct {
	Subject string    `json:"sub"`
	Act     *actClaim `json:"act,omitempty"`
}

type delegatedClaims struct {
	Issuer         string          `json:"iss"`
	Type           string          `json:"typ"`
	Subject        string          `json:"sub"`
	Audience       json.RawMessage `json:"aud"`
	ClientID       string          `json:"client_id"`
	Act            *actClaim       `json:"act"`
	Scope          string          `json:"scope"`
	ResourceIDs    []string        `json:"resource_ids"`
	DelegationID   string          `json:"delegation_id"`
	OrgID          string          `json:"org_id"`
	BindingMessage string          `json:"binding_message"`
	Kind           string          `json:"delegation_kind"`
	ActionHash     string          `json:"action_hash"`
	Confirm        *confirmation   `json:"cnf"`
	ClientName     string          `json:"client_name"`
	TokenID        string          `json:"jti"`
	IssuedAt       int64           `json:"iat"`
	ExpiresAt      int64           `json:"exp"`
}

// VerifyDelegated validates a delegated access token.
//
// A token bound to a key (it carries `cnf`) is only accepted as
// `Authorization: DPoP` with a matching proof; an unbound one only as
// `Authorization: Bearer`. Set requireProof to refuse unbound tokens.
//
// Verification is offline, so a revocation takes effect when the token expires
// (at most 10 minutes). Use token introspection where that is too long.
func (v *Verifier) VerifyDelegated(ctx context.Context, request *http.Request, requireProof bool) (*DelegatedPrincipal, error) {
	if request == nil {
		return nil, invalid(errors.New("request is nil"))
	}
	scheme := "Bearer"
	if value := request.Header.Get("Authorization"); len(value) > 5 && strings.EqualFold(value[:5], "DPoP ") {
		scheme = "DPoP"
	}
	token, err := singleCredentialHeader(request.Header, "Authorization", scheme)
	if err != nil {
		return nil, invalid(err)
	}
	claims, err := v.verifyDelegatedToken(ctx, token)
	if err != nil {
		return nil, err
	}
	bound := claims.Confirm != nil
	if bound != (scheme == "DPoP") || (requireProof && !bound) {
		return nil, invalid(errors.New("authorization scheme does not match the token binding"))
	}
	principal := &DelegatedPrincipal{
		UserID: claims.Subject, ClientID: claims.ClientID, OrgID: claims.OrgID,
		DelegationID: claims.DelegationID, Permissions: strings.Fields(claims.Scope),
		ResourceIDs: claims.ResourceIDs, BindingMessage: claims.BindingMessage,
		Kind: claims.Kind, ActionHash: claims.ActionHash,
		Audience: v.audience, TokenID: claims.TokenID,
		IssuedAt: time.Unix(claims.IssuedAt, 0), ExpiresAt: time.Unix(claims.ExpiresAt, 0),
		Actor: claims.Act.Subject, ActorName: claims.ClientName,
	}
	for act := claims.Act; act != nil; act = act.Act {
		principal.ActorChain = append(principal.ActorChain, act.Subject)
		if len(principal.ActorChain) > v.maxHops {
			return nil, invalid(errors.New("actor chain is too long"))
		}
	}
	if !bound {
		return principal, nil
	}

	proof, err := singleRawHeader(request.Header, "DPoP")
	if err != nil {
		return nil, invalid(err)
	}
	externalURL, err := v.externalURL(request)
	if err != nil {
		return nil, invalid(err)
	}
	expectedHTU, err := normalizeHTU(externalURL.String())
	if err != nil {
		return nil, invalid(err)
	}
	jkt, dpop, err := verifyDPoP(proof, request.Method, expectedHTU, token, v.clock(), v.clockSkew)
	if err != nil || jkt != claims.Confirm.JKT {
		return nil, invalid(err)
	}
	claimed, err := v.replay.Claim(ctx, "dpop:"+jkt+":"+dpop.TokenID, v.clock().Add(2*v.clockSkew))
	if err != nil {
		return nil, failure(FailureStoreUnavailable, err)
	}
	if !claimed {
		return nil, failure(FailureReplay, errors.New("proof identifier already claimed"))
	}
	principal.KeyThumbprint = jkt
	return principal, nil
}

func (v *Verifier) verifyDelegatedToken(ctx context.Context, token string) (*delegatedClaims, error) {
	headerPart, claimsPart, signaturePart, err := splitJWT(token)
	if err != nil {
		return nil, invalid(err)
	}
	headerBytes, err := decodeSegment(headerPart)
	if err != nil {
		return nil, invalid(err)
	}
	header, err := decodeObject(headerBytes)
	if err != nil || !onlyKeys(header, "alg", "typ", "kid") || stringMember(header, "typ") != "at+jwt" {
		return nil, invalid(errors.New("invalid access token JOSE header"))
	}
	kid := stringMember(header, "kid")
	if kid == "" || len(kid) > 200 || hasControl(kid) {
		return nil, invalid(errors.New("invalid key id"))
	}
	key, err := v.keyFor(ctx, kid)
	if err != nil {
		return nil, err
	}
	signature, err := decodeSegment(signaturePart)
	if err != nil || stringMember(header, "alg") != key.algorithm() || !key.verify([]byte(headerPart+"."+claimsPart), signature) {
		return nil, invalid(errors.New("invalid issuer signature"))
	}
	claimsBytes, err := decodeSegment(claimsPart)
	if err != nil {
		return nil, invalid(err)
	}
	if err := rejectDuplicateJSON(claimsBytes); err != nil {
		return nil, invalid(err)
	}
	var claims delegatedClaims
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		return nil, invalid(err)
	}
	now := v.clock().Unix()
	skew := int64(v.clockSkew / time.Second)
	maxTTL := int64(v.maxTokenTTL / time.Second)
	if claims.Issuer != v.issuer || claims.Type != "delegated" || !audienceContains(claims.Audience, v.audience) {
		return nil, invalid(errors.New("issuer, token type or audience mismatch"))
	}
	if claims.ExpiresAt <= claims.IssuedAt || claims.ExpiresAt-claims.IssuedAt > maxTTL || claims.IssuedAt > now+skew || claims.ExpiresAt < now-skew {
		return nil, invalid(errors.New("token lifetime is outside accepted bounds"))
	}
	if !validIdentifier(claims.Subject) || claims.Act == nil || claims.Act.Subject == "" || claims.DelegationID == "" || !validJTI(claims.TokenID) {
		return nil, invalid(errors.New("missing delegation claims"))
	}
	if claims.Confirm != nil && !validThumbprint(claims.Confirm.JKT) {
		return nil, invalid(errors.New("invalid key binding"))
	}
	return &claims, nil
}
