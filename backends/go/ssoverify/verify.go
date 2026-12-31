// Package ssoverify verifies Super SSO Agent Identity (OAI) credentials at a
// resource-server boundary. It validates the issuer JWT, JWKS rotation, DPoP
// proof-of-possession, replay protection, audience, lifetime and delegation
// narrowing before returning an actionable principal.
package ssoverify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	maxJWTBytes        = 16 * 1024
	maxJWKSBytes       = 1024 * 1024
	maxJWKSKeys        = 32
	maxJTIBytes        = 200
	maxOpaqueSetSize   = 64
	maxIdentifierBytes = 200
	maxOpaqueBytes     = 128
)

type Failure string

const (
	FailureInvalidCredential Failure = "invalid_credential"
	FailureReplay            Failure = "replay_detected"
	FailureKeyUnavailable    Failure = "issuer_key_unavailable"
	FailureStoreUnavailable  Failure = "replay_store_unavailable"
)

// VerificationError intentionally exposes only a bounded category. The cause
// is available to trusted logs through Unwrap, but callers should return one
// generic 401 response to avoid turning verification into an identity oracle.
type VerificationError struct {
	Failure Failure
	cause   error
}

func (e *VerificationError) Error() string { return "ssoverify: " + string(e.Failure) }
func (e *VerificationError) Unwrap() error { return e.cause }

func IsFailure(err error, failure Failure) bool {
	var target *VerificationError
	return errors.As(err, &target) && target.Failure == failure
}

// What Middleware answers: the same error shape as the TypeScript middleware.
const unauthorizedBody = `{"error":{"code":"unauthorized","message":"This route needs a valid token.","hint":"Send ` + "`" + `Authorization: Bearer <access token>` + "`" + `."}}` + "\n"

type ExternalURLFunc func(*http.Request) (*url.URL, error)

type Config struct {
	Issuer                      string
	JWKSURL                     string
	Audience                    string
	HTTPClient                  *http.Client
	ReplayStore                 ReplayStore
	ExternalURL                 ExternalURLFunc
	Clock                       func() time.Time
	ClockSkew                   time.Duration
	MaxTokenTTL                 time.Duration
	MaxDelegationHops           int
	JWKSCacheTTL                time.Duration
	UnknownKIDRefreshInterval   time.Duration
	AllowInsecureLoopbackIssuer bool
}

type Verifier struct {
	issuer          string
	audience        string
	jwksURL         *url.URL
	httpClient      *http.Client
	replay          ReplayStore
	externalURL     ExternalURLFunc
	clock           func() time.Time
	clockSkew       time.Duration
	maxTokenTTL     time.Duration
	maxHops         int
	cacheTTL        time.Duration
	unknownKIDDelay time.Duration

	cacheMu     sync.RWMutex
	refreshMu   sync.Mutex
	keys        map[string]publicKey
	cacheExpiry time.Time
	lastRefresh time.Time
}

type Principal struct {
	Subject string
	AgentID string
	// OwnerSubject and OwnerUserID name the Human accountable for the Agent.
	OwnerSubject  string
	OwnerUserID   string
	Issuer        string
	Audience      string
	Workspace     string
	Projects      []string
	Capabilities  []string
	TokenID       string
	KeyThumbprint string
	IssuedAt      time.Time
	ExpiresAt     time.Time
	Delegation    []DelegationHop
}

type principalContextKey struct{}

type DelegationHop struct {
	Issuer       string   `json:"iss"`
	Capabilities []string `json:"cap"`
	Projects     []string `json:"pid"`
}

type actor struct {
	Subject string `json:"sub"`
}

type confirmation struct {
	JKT string `json:"jkt"`
}

type oaiClaims struct {
	Issuer  string `json:"iss"`
	Type    string `json:"typ"`
	Subject string `json:"sub"`
	Owner   actor  `json:"owner"`
	// LegacyActor is how issuers before the `owner` claim named the same
	// Human. Read only when `owner` is absent, so a verifier upgraded first
	// keeps working through a rolling upgrade.
	LegacyActor actor           `json:"act"`
	Audience    json.RawMessage `json:"aud"`
	Workspace   string          `json:"wid"`
	Projects    []string        `json:"pid"`
	Confirm     confirmation    `json:"cnf"`
	Delegation  []DelegationHop `json:"dlg"`
	TokenID     string          `json:"jti"`
	IssuedAt    int64           `json:"iat"`
	ExpiresAt   int64           `json:"exp"`
}

type dpopClaims struct {
	Method    string `json:"htm"`
	URL       string `json:"htu"`
	IssuedAt  int64  `json:"iat"`
	TokenHash string `json:"ath"`
	TokenID   string `json:"jti"`
}

func New(config Config) (*Verifier, error) {
	issuer, err := parseEndpoint(config.Issuer, config.AllowInsecureLoopbackIssuer)
	if err != nil {
		return nil, fmt.Errorf("ssoverify: invalid issuer: %w", err)
	}
	if issuer.RawQuery != "" || issuer.Fragment != "" {
		return nil, errors.New("ssoverify: issuer must not contain query or fragment")
	}
	issuer.RawQuery = ""
	issuer.Fragment = ""
	issuer.Path = strings.TrimRight(issuer.Path, "/")
	cleanIssuer := issuer.String()
	if config.Audience == "" || len(config.Audience) > maxIdentifierBytes || hasWhitespace(config.Audience) || hasControl(config.Audience) {
		return nil, errors.New("ssoverify: audience is required and must be bounded")
	}
	if config.ReplayStore == nil {
		return nil, errors.New("ssoverify: ReplayStore is required")
	}
	jwksRaw := config.JWKSURL
	if jwksRaw == "" {
		jwksRaw = cleanIssuer + "/.well-known/jwks.json"
	}
	jwksURL, err := parseEndpoint(jwksRaw, config.AllowInsecureLoopbackIssuer)
	if err != nil {
		return nil, fmt.Errorf("ssoverify: invalid JWKS URL: %w", err)
	}
	if jwksURL.RawQuery != "" || jwksURL.Fragment != "" {
		return nil, errors.New("ssoverify: JWKS URL must not contain query or fragment")
	}

	clockSkew := defaultDuration(config.ClockSkew, 60*time.Second)
	maxTokenTTL := defaultDuration(config.MaxTokenTTL, 15*time.Minute)
	cacheTTL := defaultDuration(config.JWKSCacheTTL, 5*time.Minute)
	unknownDelay := defaultDuration(config.UnknownKIDRefreshInterval, 5*time.Second)
	maxHops := config.MaxDelegationHops
	if maxHops == 0 {
		maxHops = 3
	}
	if clockSkew < time.Second || clockSkew > 5*time.Minute || maxTokenTTL < time.Minute || maxTokenTTL > 24*time.Hour || cacheTTL < time.Second || cacheTTL > 24*time.Hour || maxHops < 1 || maxHops > 16 {
		return nil, errors.New("ssoverify: verifier bounds are invalid")
	}

	client := &http.Client{Timeout: 3 * time.Second}
	if config.HTTPClient != nil {
		copy := *config.HTTPClient
		client = &copy
		if client.Timeout == 0 {
			client.Timeout = 3 * time.Second
		}
	}
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return errors.New("ssoverify: JWKS redirects are disabled")
	}
	clock := config.Clock
	if clock == nil {
		clock = time.Now
	}
	external := config.ExternalURL
	if external == nil {
		external = requestExternalURL
	}

	return &Verifier{
		issuer: cleanIssuer, audience: config.Audience, jwksURL: jwksURL,
		httpClient: client, replay: config.ReplayStore, externalURL: external,
		clock: clock, clockSkew: clockSkew, maxTokenTTL: maxTokenTTL,
		maxHops: maxHops, cacheTTL: cacheTTL, unknownKIDDelay: unknownDelay,
		keys: make(map[string]publicKey),
	}, nil
}

// Verify validates both Authorization: DPoP and the DPoP proof header. It does
// not authorize a business action: the resource server must intersect the
// returned final-hop capabilities/projects with its own grant data.
func (v *Verifier) Verify(ctx context.Context, request *http.Request) (*Principal, error) {
	if request == nil {
		return nil, invalid(errors.New("request is nil"))
	}
	token, err := singleCredentialHeader(request.Header, "Authorization", "DPoP")
	if err != nil {
		return nil, invalid(err)
	}
	proof, err := singleRawHeader(request.Header, "DPoP")
	if err != nil {
		return nil, invalid(err)
	}
	claims, err := v.verifyOAI(ctx, token)
	if err != nil {
		return nil, err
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
	replayKey := "dpop:" + jkt + ":" + dpop.TokenID
	claimed, err := v.replay.Claim(ctx, replayKey, v.clock().Add(2*v.clockSkew))
	if err != nil {
		return nil, failure(FailureStoreUnavailable, err)
	}
	if !claimed {
		return nil, failure(FailureReplay, errors.New("proof identifier already claimed"))
	}

	final := claims.Delegation[len(claims.Delegation)-1]
	agentID := strings.TrimPrefix(claims.Subject, "agent:")
	ownerID := strings.TrimPrefix(claims.Owner.Subject, "user:")
	return &Principal{
		Subject: claims.Subject, AgentID: agentID, OwnerSubject: claims.Owner.Subject,
		OwnerUserID: ownerID, Issuer: claims.Issuer, Audience: v.audience,
		Workspace: claims.Workspace, Projects: cloneStrings(final.Projects),
		Capabilities: cloneStrings(final.Capabilities), TokenID: claims.TokenID,
		KeyThumbprint: claims.Confirm.JKT, IssuedAt: time.Unix(claims.IssuedAt, 0),
		ExpiresAt: time.Unix(claims.ExpiresAt, 0), Delegation: cloneDelegation(claims.Delegation),
	}, nil
}

// Middleware rejects invalid credentials with one generic 401 and stores the
// verified Principal in the request context for the next handler.
func (v *Verifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		principal, err := v.Verify(request.Context(), request)
		if err != nil {
			response.Header().Set("WWW-Authenticate", "DPoP")
			response.Header().Set("Content-Type", "application/json")
			response.Header().Set("Cache-Control", "no-store")
			response.WriteHeader(http.StatusUnauthorized)
			_, _ = response.Write([]byte(unauthorizedBody))
			return
		}
		ctx := context.WithValue(request.Context(), principalContextKey{}, principal)
		next.ServeHTTP(response, request.WithContext(ctx))
	})
}

func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	principal, ok := ctx.Value(principalContextKey{}).(*Principal)
	if !ok || principal == nil {
		return Principal{}, false
	}
	copy := *principal
	copy.Projects = cloneStrings(principal.Projects)
	copy.Capabilities = cloneStrings(principal.Capabilities)
	copy.Delegation = cloneDelegation(principal.Delegation)
	return copy, true
}

func (v *Verifier) verifyOAI(ctx context.Context, token string) (*oaiClaims, error) {
	headerPart, claimsPart, signaturePart, err := splitJWT(token)
	if err != nil {
		return nil, invalid(err)
	}
	headerBytes, err := decodeSegment(headerPart)
	if err != nil {
		return nil, invalid(err)
	}
	header, err := decodeObject(headerBytes)
	if err != nil || !onlyKeys(header, "alg", "typ", "kid") || stringMember(header, "typ") != "oai" {
		return nil, invalid(errors.New("invalid OAI JOSE header"))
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
	var claims oaiClaims
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		return nil, invalid(err)
	}
	if err := v.validateClaims(&claims); err != nil {
		return nil, invalid(err)
	}
	return &claims, nil
}

func (v *Verifier) validateClaims(claims *oaiClaims) error {
	now := v.clock().Unix()
	skew := int64(v.clockSkew / time.Second)
	maxTTL := int64(v.maxTokenTTL / time.Second)
	if claims.Issuer != v.issuer || claims.Type != "oai" || !audienceContains(claims.Audience, v.audience) {
		return errors.New("issuer, token type or audience mismatch")
	}
	if claims.Owner.Subject == "" {
		claims.Owner = claims.LegacyActor
	}
	if !validPrefixedUUID(claims.Subject, "agent:") || !validPrefixedUUID(claims.Owner.Subject, "user:") {
		return errors.New("invalid subject or accountable owner")
	}
	if claims.ExpiresAt <= claims.IssuedAt || claims.ExpiresAt-claims.IssuedAt > maxTTL || claims.IssuedAt > now+skew || claims.ExpiresAt < now-skew || claims.IssuedAt < now-maxTTL-skew {
		return errors.New("token lifetime is outside accepted bounds")
	}
	if !validIdentifier(claims.Workspace) || !validJTI(claims.TokenID) || !validThumbprint(claims.Confirm.JKT) {
		return errors.New("invalid bounded claim")
	}
	if err := validOpaqueSet(claims.Projects); err != nil {
		return err
	}
	if err := VerifyDelegationChain(claims.Delegation, v.maxHops); err != nil {
		return err
	}
	if claims.Delegation[0].Issuer != claims.Owner.Subject {
		return errors.New("delegation root is not the accountable owner")
	}
	final := claims.Delegation[len(claims.Delegation)-1]
	if !sameSet(final.Projects, claims.Projects) {
		return errors.New("top-level project scope conflicts with delegation")
	}
	return nil
}

func VerifyDelegationChain(chain []DelegationHop, maxHops int) error {
	if len(chain) == 0 || len(chain) > maxHops {
		return errors.New("invalid delegation chain length")
	}
	for index, hop := range chain {
		if !validIdentifier(hop.Issuer) || (index > 0 && !validPrefixedUUID(hop.Issuer, "agent:")) {
			return errors.New("invalid delegation issuer")
		}
		if err := validOpaqueSet(hop.Capabilities); err != nil {
			return err
		}
		if err := validOpaqueSet(hop.Projects); err != nil {
			return err
		}
		if index > 0 && (!isSubset(hop.Capabilities, chain[index-1].Capabilities) || !isSubset(hop.Projects, chain[index-1].Projects)) {
			return errors.New("delegation widens authority")
		}
	}
	return nil
}

func verifyDPoP(proof, method, expectedHTU, token string, now time.Time, skew time.Duration) (string, *dpopClaims, error) {
	headerPart, claimsPart, signaturePart, err := splitJWT(proof)
	if err != nil {
		return "", nil, err
	}
	headerBytes, err := decodeSegment(headerPart)
	if err != nil {
		return "", nil, err
	}
	header, err := decodeObject(headerBytes)
	if err != nil || !onlyKeys(header, "alg", "typ", "jwk") || stringMember(header, "typ") != "dpop+jwt" {
		return "", nil, errors.New("invalid DPoP JOSE header")
	}
	jwkRaw, ok := header["jwk"]
	if !ok {
		return "", nil, errors.New("missing DPoP JWK")
	}
	key, jkt, err := parsePublicJWK(jwkRaw, false)
	if err != nil {
		return "", nil, err
	}
	signature, err := decodeSegment(signaturePart)
	if err != nil || stringMember(header, "alg") != key.algorithm() || !key.verify([]byte(headerPart+"."+claimsPart), signature) {
		return "", nil, errors.New("invalid DPoP signature")
	}
	claimsBytes, err := decodeSegment(claimsPart)
	if err != nil {
		return "", nil, err
	}
	if err := rejectDuplicateJSON(claimsBytes); err != nil {
		return "", nil, err
	}
	var claims dpopClaims
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		return "", nil, err
	}
	normalized, err := normalizeHTU(claims.URL)
	if err != nil || normalized != expectedHTU || !strings.EqualFold(claims.Method, method) {
		return "", nil, errors.New("DPoP request binding mismatch")
	}
	if delta := now.Unix() - claims.IssuedAt; delta > int64(skew/time.Second) || delta < -int64(skew/time.Second) {
		return "", nil, errors.New("DPoP iat outside accepted window")
	}
	if !validJTI(claims.TokenID) {
		return "", nil, errors.New("invalid DPoP jti")
	}
	digest := sha256.Sum256([]byte(token))
	if claims.TokenHash != base64.RawURLEncoding.EncodeToString(digest[:]) {
		return "", nil, errors.New("DPoP ath mismatch")
	}
	return jkt, &claims, nil
}

func (v *Verifier) keyFor(ctx context.Context, kid string) (publicKey, error) {
	now := v.clock()
	v.cacheMu.RLock()
	key, known := v.keys[kid]
	fresh := now.Before(v.cacheExpiry)
	lastRefresh := v.lastRefresh
	v.cacheMu.RUnlock()
	if known && fresh {
		return key, nil
	}
	if !known && fresh && now.Sub(lastRefresh) < v.unknownKIDDelay {
		return nil, invalid(errors.New("unknown key id"))
	}
	if err := v.refresh(ctx, kid); err != nil {
		return nil, failure(FailureKeyUnavailable, err)
	}
	v.cacheMu.RLock()
	key, known = v.keys[kid]
	v.cacheMu.RUnlock()
	if !known {
		return nil, invalid(errors.New("unknown key id"))
	}
	return key, nil
}

func (v *Verifier) refresh(ctx context.Context, kid string) error {
	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()
	now := v.clock()
	v.cacheMu.RLock()
	_, known := v.keys[kid]
	stillFresh := now.Before(v.cacheExpiry)
	lastRefresh := v.lastRefresh
	v.cacheMu.RUnlock()
	// Another caller may have refreshed while this caller waited for refreshMu.
	// Re-check both the requested key and the unknown-kid throttle under the
	// singleflight lock so a burst cannot serialize into a JWKS fetch storm.
	if known && stillFresh {
		return nil
	}
	if !known && stillFresh && now.Sub(lastRefresh) < v.unknownKIDDelay {
		return nil
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL.String(), nil)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "ssoverify-go/0.1")
	response, err := v.httpClient.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("JWKS returned HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxJWKSBytes+1))
	if err != nil {
		return err
	}
	if len(body) > maxJWKSBytes {
		return errors.New("JWKS response is too large")
	}
	keys, err := parseJWKS(body)
	if err != nil {
		return err
	}
	v.cacheMu.Lock()
	v.keys = keys
	v.lastRefresh = now
	v.cacheExpiry = now.Add(v.cacheTTL)
	v.cacheMu.Unlock()
	return nil
}

func parseJWKS(body []byte) (map[string]publicKey, error) {
	object, err := decodeObject(body)
	if err != nil || !onlyKeys(object, "keys") {
		return nil, errors.New("invalid JWKS document")
	}
	var rawKeys []json.RawMessage
	if err := json.Unmarshal(object["keys"], &rawKeys); err != nil || len(rawKeys) == 0 || len(rawKeys) > maxJWKSKeys {
		return nil, errors.New("invalid JWKS key count")
	}
	result := make(map[string]publicKey, len(rawKeys))
	for _, raw := range rawKeys {
		key, _, err := parsePublicJWK(raw, true)
		if errors.Is(err, errUnknownAlgorithm) {
			// An issuer publishes the next algorithm's keys before it signs
			// with them; they must not stop the ones this verifier knows.
			continue
		}
		if err != nil {
			return nil, err
		}
		object, _ := decodeObject(raw)
		kid := stringMember(object, "kid")
		if kid == "" || len(kid) > 200 || hasControl(kid) {
			return nil, errors.New("JWKS key has invalid kid")
		}
		if _, duplicate := result[kid]; duplicate {
			return nil, errors.New("JWKS contains duplicate kid")
		}
		result[kid] = key
	}
	if len(result) == 0 {
		return nil, errors.New("JWKS has no key this verifier can use")
	}
	return result, nil
}

func splitJWT(token string) (string, string, string, error) {
	if len(token) == 0 || len(token) > maxJWTBytes || strings.TrimSpace(token) != token {
		return "", "", "", errors.New("JWT is empty or too large")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return "", "", "", errors.New("malformed JWT")
	}
	return parts[0], parts[1], parts[2], nil
}

func decodeSegment(raw string) ([]byte, error) {
	if strings.Contains(raw, "=") {
		return nil, errors.New("padded base64url is not accepted")
	}
	return base64.RawURLEncoding.DecodeString(raw)
}

func decodeObject(raw []byte) (map[string]json.RawMessage, error) {
	if err := rejectDuplicateJSON(raw); err != nil {
		return nil, err
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(raw, &result); err != nil || result == nil {
		return nil, errors.New("JSON value must be an object")
	}
	return result, nil
}

func rejectDuplicateJSON(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := scanJSONValue(decoder, 0); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("JSON has trailing data")
	}
	return nil
}

func scanJSONValue(decoder *json.Decoder, depth int) error {
	if depth > 32 {
		return errors.New("JSON nesting is too deep")
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("JSON object key is not a string")
			}
			if _, duplicate := seen[key]; duplicate {
				return errors.New("JSON object contains duplicate key")
			}
			seen[key] = struct{}{}
			if err := scanJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim('}') {
			return errors.New("malformed JSON object")
		}
	case '[':
		for decoder.More() {
			if err := scanJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim(']') {
			return errors.New("malformed JSON array")
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	return nil
}

func singleCredentialHeader(header http.Header, name, scheme string) (string, error) {
	value, err := singleRawHeader(header, name)
	if err != nil {
		return "", err
	}
	prefix, credential, ok := strings.Cut(value, " ")
	if !ok || !strings.EqualFold(prefix, scheme) || credential == "" || strings.ContainsAny(credential, " \t\r\n") {
		return "", errors.New("invalid authorization scheme")
	}
	return credential, nil
}

func singleRawHeader(header http.Header, name string) (string, error) {
	values := header.Values(name)
	if len(values) != 1 || values[0] == "" || len(values[0]) > maxJWTBytes+16 || strings.ContainsAny(values[0], "\r\n") {
		return "", errors.New("header must occur exactly once and be bounded")
	}
	return values[0], nil
}

func requestExternalURL(request *http.Request) (*url.URL, error) {
	if request.Host == "" || hasControl(request.Host) {
		return nil, errors.New("request has no valid host")
	}
	scheme := "http"
	if request.TLS != nil {
		scheme = "https"
	}
	return &url.URL{Scheme: scheme, Host: request.Host, Path: request.URL.Path, RawPath: request.URL.RawPath}, nil
}

func normalizeHTU(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || parsed.User != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", errors.New("HTU must be an absolute HTTP URL without userinfo")
	}
	hostname := strings.ToLower(parsed.Hostname())
	if hostname == "" || !isASCII(hostname) {
		return "", errors.New("HTU host is invalid")
	}
	port := parsed.Port()
	if (parsed.Scheme == "https" && port == "443") || (parsed.Scheme == "http" && port == "80") {
		port = ""
	}
	if strings.Contains(hostname, ":") {
		parsed.Host = "[" + hostname + "]"
	} else {
		parsed.Host = hostname
	}
	if port != "" {
		parsed.Host = net.JoinHostPort(hostname, port)
	}
	parsed.RawQuery = ""
	parsed.Fragment = ""
	if parsed.Path == "" {
		parsed.Path = "/"
	}
	return parsed.String(), nil
}

func parseEndpoint(raw string, allowLoopback bool) (*url.URL, error) {
	if raw == "" || len(raw) > 2048 {
		return nil, errors.New("endpoint is empty or too long")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || parsed.User != nil || !isASCII(parsed.Hostname()) {
		return nil, errors.New("endpoint must be an absolute URL without userinfo")
	}
	if parsed.Scheme == "https" {
		return parsed, nil
	}
	if parsed.Scheme == "http" && allowLoopback && isLoopbackHost(parsed.Hostname()) {
		return parsed, nil
	}
	return nil, errors.New("endpoint must use HTTPS; loopback HTTP requires explicit development opt-in")
}

func audienceContains(raw json.RawMessage, expected string) bool {
	var single string
	if json.Unmarshal(raw, &single) == nil {
		return single == expected
	}
	var multiple []string
	if json.Unmarshal(raw, &multiple) != nil || len(multiple) == 0 || len(multiple) > 16 {
		return false
	}
	for _, audience := range multiple {
		if audience == expected {
			return true
		}
	}
	return false
}

func validOpaqueSet(values []string) error {
	if len(values) > maxOpaqueSetSize {
		return errors.New("opaque set is too large")
	}
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if value == "" || len(value) > maxOpaqueBytes || hasWhitespace(value) || hasControl(value) {
			return errors.New("opaque set contains invalid identifier")
		}
		if _, duplicate := seen[value]; duplicate {
			return errors.New("opaque set contains duplicate identifier")
		}
		seen[value] = struct{}{}
	}
	return nil
}

func validIdentifier(value string) bool {
	return value != "" && len(value) <= maxIdentifierBytes && !hasWhitespace(value) && !hasControl(value)
}

func validJTI(value string) bool {
	return len(value) >= 16 && len(value) <= maxJTIBytes && !strings.ContainsAny(value, " \t\r\n") && !hasControl(value)
}

func validThumbprint(value string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size
}

func validPrefixedUUID(value, prefix string) bool {
	raw := strings.TrimPrefix(value, prefix)
	if raw == value || len(raw) != 36 {
		return false
	}
	for index, char := range raw {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			if char != '-' {
				return false
			}
			continue
		}
		if !strings.ContainsRune("0123456789abcdefABCDEF", char) {
			return false
		}
	}
	return true
}

func isSubset(candidate, parent []string) bool {
	allowed := make(map[string]struct{}, len(parent))
	for _, item := range parent {
		allowed[item] = struct{}{}
	}
	for _, item := range candidate {
		if _, ok := allowed[item]; !ok {
			return false
		}
	}
	return true
}

func sameSet(left, right []string) bool {
	return len(left) == len(right) && isSubset(left, right) && isSubset(right, left)
}

func onlyKeys(object map[string]json.RawMessage, allowed ...string) bool {
	set := make(map[string]struct{}, len(allowed))
	for _, key := range allowed {
		set[key] = struct{}{}
	}
	for key := range object {
		if _, ok := set[key]; !ok {
			return false
		}
	}
	return true
}

func stringMember(object map[string]json.RawMessage, key string) string {
	var value string
	if raw, ok := object[key]; ok {
		_ = json.Unmarshal(raw, &value)
	}
	return value
}

func hasControl(value string) bool {
	for _, char := range value {
		if char < 0x20 || char == 0x7f {
			return true
		}
	}
	return false
}

func hasWhitespace(value string) bool {
	for _, char := range value {
		if unicode.IsSpace(char) {
			return true
		}
	}
	return false
}

func isASCII(value string) bool {
	for _, char := range value {
		if char > 0x7f {
			return false
		}
	}
	return true
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func defaultDuration(value, fallback time.Duration) time.Duration {
	if value == 0 {
		return fallback
	}
	return value
}

func cloneStrings(values []string) []string {
	return append([]string(nil), values...)
}

func cloneDelegation(values []DelegationHop) []DelegationHop {
	result := make([]DelegationHop, len(values))
	for index, value := range values {
		result[index] = DelegationHop{Issuer: value.Issuer, Capabilities: cloneStrings(value.Capabilities), Projects: cloneStrings(value.Projects)}
	}
	return result
}

func invalid(cause error) error {
	if cause == nil {
		cause = errors.New("credential binding mismatch")
	}
	return failure(FailureInvalidCredential, cause)
}

func failure(kind Failure, cause error) error {
	return &VerificationError{Failure: kind, cause: cause}
}
