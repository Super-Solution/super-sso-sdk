package ssoverify

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestVerifyDelegatedBearer(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{
			"kty": "OKP", "crv": "Ed25519", "x": encode(public), "kid": "k1", "alg": "EdDSA", "use": "sig",
		}}})
	}))
	defer server.Close()
	verifier, err := New(Config{
		Issuer: server.URL, Audience: "https://mcp.example.test/mcp",
		ReplayStore: NewMemoryReplayStore(100), AllowInsecureLoopbackIssuer: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	sign := func(edit func(map[string]any)) string {
		now := time.Now().Unix()
		claims := map[string]any{
			"iss": server.URL, "typ": "delegated", "sub": "11111111-1111-4111-8111-111111111111",
			"aud": "https://mcp.example.test/mcp", "client_id": "dyn_abc",
			"act":   map[string]any{"sub": "agent:2", "act": map[string]any{"sub": "agent:1"}},
			"scope": "docs.read", "delegation_id": "d1", "resource_ids": []string{"doc:1"},
			"jti": "0123456789abcdef0123456789abcdef", "iat": now, "exp": now + 600,
		}
		edit(claims)
		header, _ := json.Marshal(map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": "k1"})
		body, _ := json.Marshal(claims)
		input := encode(header) + "." + encode(body)
		return input + "." + encode(ed25519.Sign(private, []byte(input)))
	}
	verify := func(token string, requireProof bool) (*DelegatedPrincipal, error) {
		request := httptest.NewRequest(http.MethodPost, "https://mcp.example.test/mcp", nil)
		request.Header.Set("Authorization", "Bearer "+token)
		return verifier.VerifyDelegated(context.Background(), request, requireProof)
	}

	principal, err := verify(sign(func(map[string]any) {}), false)
	if err != nil {
		t.Fatal(err)
	}
	if principal.Actor != "agent:2" || len(principal.ActorChain) != 2 {
		t.Fatalf("actor chain: %+v", principal)
	}
	if !principal.Allows("docs.read") || principal.Allows("docs.write") {
		t.Fatal("permissions were not read exactly")
	}
	if !principal.AllowsResource("doc:1") || principal.AllowsResource("doc:2") {
		t.Fatal("narrowing was not read exactly")
	}
	for name, edit := range map[string]func(map[string]any){
		"audience": func(c map[string]any) { c["aud"] = "https://other.test" },
		"expired":  func(c map[string]any) { c["iat"] = time.Now().Unix() - 1200; c["exp"] = time.Now().Unix() - 600 },
		"no actor": func(c map[string]any) { delete(c, "act") },
		"bound":    func(c map[string]any) { c["cnf"] = map[string]any{"jkt": encode(make([]byte, 32))} },
		"type":     func(c map[string]any) { c["typ"] = "access" },
	} {
		if _, err := verify(sign(edit), false); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	if _, err := verify(sign(func(map[string]any) {}), true); err == nil {
		t.Fatal("an unbound token passed a resource that requires proof")
	}
}
