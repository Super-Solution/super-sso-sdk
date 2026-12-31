package ssoverify

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testAgentID = "22222222-2222-4222-8222-222222222222"
	testUserID  = "11111111-1111-4111-8111-111111111111"
	testTarget  = "https://tasks.example.com/api/work-items/claim"
)

type keyState struct {
	mu  sync.RWMutex
	kid string
	key signer
}

type fixture struct {
	verifier *Verifier
	server   *httptest.Server
	issuer   *keyState
	agentKey signer
	nowMu    sync.RWMutex
	now      time.Time
	requests atomic.Int64
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	issuer := &keyState{kid: "issuer-v1", key: deterministicKey(1)}
	f := &fixture{issuer: issuer, agentKey: deterministicKey(9), now: time.Now().UTC().Truncate(time.Second)}
	f.server = httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/jwks" {
			http.NotFound(response, request)
			return
		}
		f.requests.Add(1)
		f.issuer.mu.RLock()
		defer f.issuer.mu.RUnlock()
		response.Header().Set("content-type", "application/json")
		_ = json.NewEncoder(response).Encode(map[string]any{"keys": []any{issuerJWK(f.issuer.kid, f.issuer.key)}})
	}))
	verifier, err := New(Config{
		Issuer: f.server.URL, JWKSURL: f.server.URL + "/jwks", Audience: "tasks-api",
		AllowInsecureLoopbackIssuer: true, ReplayStore: NewMemoryReplayStore(128),
		Clock: f.clock, UnknownKIDRefreshInterval: time.Nanosecond,
	})
	if err != nil {
		f.server.Close()
		t.Fatal(err)
	}
	f.verifier = verifier
	t.Cleanup(f.server.Close)
	return f
}

func (f *fixture) clock() time.Time {
	f.nowMu.RLock()
	defer f.nowMu.RUnlock()
	return f.now
}

func (f *fixture) advance(duration time.Duration) {
	f.nowMu.Lock()
	f.now = f.now.Add(duration)
	f.nowMu.Unlock()
}

func (f *fixture) request(t *testing.T, mutateClaims func(map[string]any), mutateProof func(map[string]any), kid string, key signer) *http.Request {
	t.Helper()
	if kid == "" {
		f.issuer.mu.RLock()
		kid, key = f.issuer.kid, f.issuer.key
		f.issuer.mu.RUnlock()
	}
	now := f.clock().Unix()
	agentJWK := publicJWK(f.agentKey)
	claims := map[string]any{
		"iss": f.server.URL, "typ": "oai", "sub": "agent:" + testAgentID,
		"owner": map[string]any{"sub": "user:" + testUserID}, "aud": "tasks-api",
		"wid": "ws:acme", "pid": []string{"proj:a"}, "cnf": map[string]any{"jkt": thumbprint(agentJWK)},
		"dlg": []any{map[string]any{"iss": "user:" + testUserID, "cap": []string{"read", "worker_write"}, "pid": []string{"proj:a"}}},
		"jti": "token-11111111-1111-4111-8111-111111111111", "iat": now, "exp": now + 900,
	}
	if mutateClaims != nil {
		mutateClaims(claims)
	}
	token := signedJWT(key, map[string]any{"alg": key.algorithm(), "typ": "oai", "kid": kid}, claims)
	digest := sha256.Sum256([]byte(token))
	proofClaims := map[string]any{
		"htm": "POST", "htu": testTarget, "iat": now,
		"jti": "proof-11111111-1111-4111-8111-111111111111", "ath": base64.RawURLEncoding.EncodeToString(digest[:]),
	}
	if mutateProof != nil {
		mutateProof(proofClaims)
	}
	proof := signedJWT(f.agentKey, map[string]any{"alg": f.agentKey.algorithm(), "typ": "dpop+jwt", "jwk": agentJWK}, proofClaims)
	request := httptest.NewRequest(http.MethodPost, testTarget, nil)
	request.Header.Set("Authorization", "DPoP "+token)
	request.Header.Set("DPoP", proof)
	return request
}

func TestVerifyAcceptsBoundOAIAndRejectsReplay(t *testing.T) {
	f := newFixture(t)
	request := f.request(t, nil, nil, "", nil)
	principal, err := f.verifier.Verify(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if principal.AgentID != testAgentID || principal.OwnerUserID != testUserID || principal.Workspace != "ws:acme" {
		t.Fatalf("unexpected principal: %#v", principal)
	}
	if len(principal.Capabilities) != 2 || principal.Capabilities[0] != "read" {
		t.Fatalf("unexpected capabilities: %#v", principal.Capabilities)
	}
	if _, err := f.verifier.Verify(context.Background(), request); !IsFailure(err, FailureReplay) {
		t.Fatalf("second proof should be rejected as replay, got %v", err)
	}
}

func TestMiddlewarePublishesPrincipalAndKeepsFailuresGeneric(t *testing.T) {
	f := newFixture(t)
	handler := f.verifier.Middleware(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		principal, ok := PrincipalFromContext(request.Context())
		if !ok || principal.AgentID != testAgentID {
			http.Error(response, "missing principal", http.StatusInternalServerError)
			return
		}
		response.WriteHeader(http.StatusNoContent)
	}))

	valid := httptest.NewRecorder()
	handler.ServeHTTP(valid, f.request(t, nil, nil, "", nil))
	if valid.Code != http.StatusNoContent {
		t.Fatalf("valid request got %d: %s", valid.Code, valid.Body.String())
	}

	invalidRequest := httptest.NewRequest(http.MethodPost, testTarget, nil)
	invalid := httptest.NewRecorder()
	handler.ServeHTTP(invalid, invalidRequest)
	if invalid.Code != http.StatusUnauthorized || invalid.Body.String() != "unauthorized\n" {
		t.Fatalf("failure leaked details: %d %q", invalid.Code, invalid.Body.String())
	}
}

func TestVerifyFailsClosedOnBindingAndDelegationErrors(t *testing.T) {
	tests := []struct {
		name  string
		token func(map[string]any)
		proof func(map[string]any)
	}{
		{name: "wrong audience", token: func(claims map[string]any) { claims["aud"] = "other-service" }},
		{name: "expired", token: func(claims map[string]any) {
			claims["iat"] = time.Now().Add(-time.Hour).Unix()
			claims["exp"] = time.Now().Add(-30 * time.Minute).Unix()
		}},
		{name: "wrong method", proof: func(claims map[string]any) { claims["htm"] = "DELETE" }},
		{name: "wrong URL", proof: func(claims map[string]any) { claims["htu"] = "https://tasks.example.com/other" }},
		{name: "wrong token hash", proof: func(claims map[string]any) { claims["ath"] = base64.RawURLEncoding.EncodeToString(make([]byte, 32)) }},
		{name: "capability widening", token: func(claims map[string]any) {
			claims["dlg"] = []any{
				map[string]any{"iss": "user:" + testUserID, "cap": []string{"read"}, "pid": []string{"proj:a"}},
				map[string]any{"iss": "agent:" + testAgentID, "cap": []string{"read", "write"}, "pid": []string{"proj:a"}},
			}
		}},
		{name: "top level project disagreement", token: func(claims map[string]any) { claims["pid"] = []string{"proj:b"} }},
	}
	for index, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newFixture(t)
			request := f.request(t, test.token, func(claims map[string]any) {
				claims["jti"] = "proof-22222222-2222-4222-8222-" + string(rune('a'+index)) + "22222222222"
				if test.proof != nil {
					test.proof(claims)
				}
			}, "", nil)
			if _, err := f.verifier.Verify(context.Background(), request); !IsFailure(err, FailureInvalidCredential) {
				t.Fatalf("credential should fail closed, got %v", err)
			}
		})
	}
}

func TestKeysOfUnknownAlgorithmsAreSkipped(t *testing.T) {
	known, _ := json.Marshal(issuerJWK("known", deterministicKey(1)))
	next := `{"kty":"AKP","alg":"ML-DSA-99","kid":"next","use":"sig","pub":"AA"}`
	keys, err := parseJWKS([]byte(`{"keys":[` + next + `,{"kty":"FUTURE","kid":"later"},` + string(known) + `]}`))
	if err != nil || len(keys) != 1 || keys["known"] == nil {
		t.Fatalf("only the known key should be left, got %v, %v", keys, err)
	}
	if _, err := parseJWKS([]byte(`{"keys":[` + next + `]}`)); err == nil {
		t.Fatal("a key set with nothing usable should be refused")
	}
}

func TestUnknownKIDTriggersBoundedJWKSRotationRefresh(t *testing.T) {
	f := newFixture(t)
	if _, err := f.verifier.Verify(context.Background(), f.request(t, nil, nil, "", nil)); err != nil {
		t.Fatal(err)
	}
	if f.requests.Load() != 1 {
		t.Fatalf("first verification fetched JWKS %d times", f.requests.Load())
	}

	newKey := deterministicKey(2)
	f.issuer.mu.Lock()
	f.issuer.kid, f.issuer.key = "issuer-v2", newKey
	f.issuer.mu.Unlock()
	f.advance(time.Second)
	request := f.request(t, nil, func(claims map[string]any) {
		claims["jti"] = "proof-33333333-3333-4333-8333-333333333333"
	}, "issuer-v2", newKey)
	if _, err := f.verifier.Verify(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	if f.requests.Load() != 2 {
		t.Fatalf("rotated unknown kid should cause one refresh, got %d fetches", f.requests.Load())
	}
}

func TestUnknownKIDRefreshIsSingleflightUnderBurst(t *testing.T) {
	f := newFixture(t)
	if _, err := f.verifier.Verify(context.Background(), f.request(t, nil, nil, "", nil)); err != nil {
		t.Fatal(err)
	}

	newKey := deterministicKey(3)
	f.issuer.mu.Lock()
	f.issuer.kid, f.issuer.key = "issuer-v3", newKey
	f.issuer.mu.Unlock()
	f.advance(time.Second)

	const requests = 32
	start := make(chan struct{})
	errorsByRequest := make(chan error, requests)
	for index := 0; index < requests; index++ {
		index := index
		request := f.request(t, nil, func(claims map[string]any) {
			claims["jti"] = "proof-burst-1111-4111-8111-11111111111-" + strconv.Itoa(index)
		}, "issuer-v3", newKey)
		go func() {
			<-start
			_, err := f.verifier.Verify(context.Background(), request)
			errorsByRequest <- err
		}()
	}
	close(start)
	for index := 0; index < requests; index++ {
		if err := <-errorsByRequest; err != nil {
			t.Fatalf("burst request failed: %v", err)
		}
	}
	if f.requests.Load() != 2 {
		t.Fatalf("unknown-kid burst should make one rotation fetch, got %d total fetches", f.requests.Load())
	}
}

func TestPrivateDPoPJWKAndDuplicateJSONAreRejected(t *testing.T) {
	f := newFixture(t)
	request := f.request(t, nil, nil, "", nil)
	token := request.Header.Get("Authorization")[len("DPoP "):]
	agentJWK := publicJWK(f.agentKey)
	agentJWK["d"] = base64.RawURLEncoding.EncodeToString(bytesOf(9, ed25519.SeedSize))
	proof := signedJWT(f.agentKey, map[string]any{"alg": "EdDSA", "typ": "dpop+jwt", "jwk": agentJWK}, map[string]any{
		"htm": "POST", "htu": testTarget, "iat": f.clock().Unix(),
		"jti": "proof-private-1111-4111-8111-111111111111", "ath": tokenHash(token),
	})
	request.Header.Set("DPoP", proof)
	if _, err := f.verifier.Verify(context.Background(), request); !IsFailure(err, FailureInvalidCredential) {
		t.Fatalf("private JWK should be rejected, got %v", err)
	}

	if _, err := decodeObject([]byte("{\"alg\":\"EdDSA\",\"alg\":\"none\"}")); err == nil {
		t.Fatal("duplicate JSON member should be rejected")
	}
}

func TestSharedDelegationVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../conformance/oai-delegation.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Name    string          `json:"name"`
		MaxHops int             `json:"max_hops"`
		Valid   bool            `json:"valid"`
		Chain   []DelegationHop `json:"chain"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, vector := range vectors {
		t.Run(vector.Name, func(t *testing.T) {
			err := VerifyDelegationChain(vector.Chain, vector.MaxHops)
			if (err == nil) != vector.Valid {
				t.Fatalf("valid=%v, got %v", vector.Valid, err)
			}
		})
	}
}

// signer is a test's issuer or Agent key, whatever its algorithm.
type signer interface {
	algorithm() string
	sign(message []byte) []byte
	jwk() map[string]any
}

type ed25519Signer ed25519.PrivateKey

func (s ed25519Signer) algorithm() string { return "EdDSA" }

func (s ed25519Signer) sign(message []byte) []byte {
	return ed25519.Sign(ed25519.PrivateKey(s), message)
}

func (s ed25519Signer) jwk() map[string]any {
	public := ed25519.PrivateKey(s).Public().(ed25519.PublicKey)
	return map[string]any{"kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(public)}
}

func deterministicKey(seed byte) signer {
	return ed25519Signer(ed25519.NewKeyFromSeed(bytesOf(seed, ed25519.SeedSize)))
}

func bytesOf(value byte, length int) []byte {
	result := make([]byte, length)
	for index := range result {
		result[index] = value
	}
	return result
}

func publicJWK(key signer) map[string]any { return key.jwk() }

func issuerJWK(kid string, key signer) map[string]any {
	jwk := publicJWK(key)
	jwk["kid"], jwk["alg"], jwk["use"] = kid, key.algorithm(), "sig"
	return jwk
}

func thumbprint(jwk map[string]any) string {
	member := func(name string) string { return jwk[name].(string) }
	return thumbprintOf(keyTypes[member("kty")].members, member)
}

func tokenHash(token string) string {
	digest := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func signedJWT(key signer, header, claims map[string]any) string {
	headerJSON, _ := json.Marshal(header)
	claimsJSON, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	return input + "." + base64.RawURLEncoding.EncodeToString(key.sign([]byte(input)))
}
