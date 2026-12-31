//go:build go1.27

package ssoverify

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
)

// The server's signature, key and thumbprint, as the server's own tests read
// them.
func TestSharedMLDSAVector(t *testing.T) {
	raw, err := os.ReadFile("../../../conformance/ml-dsa-65.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		JWK        json.RawMessage `json:"jwk"`
		Thumbprint string          `json:"thumbprint"`
		Token      string          `json:"token"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	key, jkt, err := parsePublicJWK(vector.JWK, false)
	if err != nil || jkt != vector.Thumbprint {
		t.Fatalf("thumbprint %q, %v", jkt, err)
	}
	header, claims, signature, err := splitJWT(vector.Token)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeSegment(signature)
	if err != nil {
		t.Fatal(err)
	}
	if !key.verify([]byte(header+"."+claims), decoded) {
		t.Fatal("the server's signature should verify")
	}
	if key.verify([]byte(header+"."+claims+"x"), decoded) {
		t.Fatal("a changed token should not verify")
	}
}

type mldsaSigner struct{ private *mldsa.PrivateKey }

func (s mldsaSigner) algorithm() string { return "ML-DSA-65" }

func (s mldsaSigner) sign(message []byte) []byte {
	signature, err := s.private.Sign(nil, message, nil)
	if err != nil {
		panic(err)
	}
	return signature
}

func (s mldsaSigner) jwk() map[string]any {
	public := base64.RawURLEncoding.EncodeToString(s.private.PublicKey().Bytes())
	return map[string]any{"kty": "AKP", "alg": "ML-DSA-65", "pub": public}
}

func TestVerifyAcceptsPostQuantumIssuerAndAgent(t *testing.T) {
	signer := func(seed byte) mldsaSigner {
		private, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytesOf(seed, mldsa.PrivateKeySize))
		if err != nil {
			t.Fatal(err)
		}
		return mldsaSigner{private}
	}
	f := newFixture(t)
	f.issuer.key, f.agentKey = signer(1), signer(9)
	if _, err := f.verifier.Verify(context.Background(), f.request(t, nil, nil, "", nil)); err != nil {
		t.Fatal(err)
	}
	// Somebody else's signature under the issuer's key id.
	forged := f.request(t, nil, nil, f.issuer.kid, signer(2))
	if _, err := f.verifier.Verify(context.Background(), forged); !IsFailure(err, FailureInvalidCredential) {
		t.Fatalf("a forged token should be rejected, got %v", err)
	}
	// The issuer's key is not for the algorithm this token names.
	confused := f.request(t, nil, nil, f.issuer.kid, deterministicKey(1))
	if _, err := f.verifier.Verify(context.Background(), confused); !IsFailure(err, FailureInvalidCredential) {
		t.Fatalf("a token for another algorithm should be rejected, got %v", err)
	}
}
