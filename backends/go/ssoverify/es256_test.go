package ssoverify

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
)

type es256Signer struct{ private *ecdsa.PrivateKey }

func (s es256Signer) algorithm() string { return "ES256" }

func (s es256Signer) sign(message []byte) []byte {
	digest := sha256.Sum256(message)
	r, sValue, err := ecdsa.Sign(rand.Reader, s.private, digest[:])
	if err != nil {
		panic(err)
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	sValue.FillBytes(signature[32:])
	return signature
}

func (s es256Signer) jwk() map[string]any {
	ecdhKey, err := s.private.PublicKey.ECDH()
	if err != nil {
		panic(err)
	}
	point := ecdhKey.Bytes()
	return map[string]any{
		"kty": "EC", "crv": "P-256",
		"x": base64.RawURLEncoding.EncodeToString(point[1:33]),
		"y": base64.RawURLEncoding.EncodeToString(point[33:]),
	}
}

func newES256Signer(t *testing.T) es256Signer {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return es256Signer{private}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func TestVerifyAcceptsES256Issuer(t *testing.T) {
	f := newFixture(t)
	f.issuer.key = newES256Signer(t)
	if _, err := f.verifier.Verify(context.Background(), f.request(t, nil, nil, "", nil)); err != nil {
		t.Fatal(err)
	}
}

func TestES256IsForTheIssuerOnly(t *testing.T) {
	jwk := publicJWK(newES256Signer(t))
	if _, _, err := parsePublicJWK(mustJSON(t, jwk), false); err == nil {
		t.Fatal("an Agent does not sign with ES256")
	}
}

func TestES256RefusesAPointOffTheCurve(t *testing.T) {
	jwk := issuerJWK("k", newES256Signer(t))
	jwk["y"] = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	if _, _, err := parsePublicJWK(mustJSON(t, jwk), true); err == nil {
		t.Fatal("the point is not on the curve")
	}
}
