package ssoverify

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

// publicKey is one key that can check a signature. Its algorithm comes from
// the key itself; a token's header only has to agree.
type publicKey interface {
	algorithm() string
	verify(message, signature []byte) bool
}

// keyType reads one JWK key type ("kty"): how a key of it is written down, and
// which members its thumbprint covers (RFC 7638), in their order.
type keyType struct {
	members  []string
	required []string
	parse    func(member func(string) string) (publicKey, error)
	// issuerOnly marks a kind Super SSO signs with but no Agent may.
	issuerOnly bool
}

var errUnknownAlgorithm = errors.New("JWK is for an algorithm this verifier does not know")

// keyTypes gains ML-DSA in builds with Go 1.27 or newer; see mldsa.go.
var keyTypes = map[string]keyType{
	"OKP": {
		members:  []string{"crv", "kty", "x"},
		required: []string{"crv", "x"},
		parse:    parseEd25519,
	},
	"EC": {
		members:    []string{"crv", "kty", "x", "y"},
		required:   []string{"crv", "x", "y"},
		parse:      parseES256,
		issuerOnly: true,
	},
}

func parsePublicJWK(raw []byte, issuerKey bool) (publicKey, string, error) {
	object, err := decodeObject(raw)
	if err != nil {
		return nil, "", err
	}
	kind, known := keyTypes[stringMember(object, "kty")]
	if !known || (kind.issuerOnly && !issuerKey) {
		return nil, "", errUnknownAlgorithm
	}
	allowed := append([]string{"kty", "alg", "use"}, kind.required...)
	if issuerKey {
		allowed = append(allowed, "kid")
	}
	if !onlyKeys(object, allowed...) {
		return nil, "", errors.New("only public JWKs are accepted")
	}
	if use := stringMember(object, "use"); use != "" && use != "sig" {
		return nil, "", errors.New("JWK use mismatch")
	}
	member := func(name string) string { return stringMember(object, name) }
	key, err := kind.parse(member)
	if err != nil {
		return nil, "", err
	}
	if alg := member("alg"); alg != "" && alg != key.algorithm() {
		return nil, "", errors.New("JWK algorithm mismatch")
	}
	return key, thumbprintOf(kind.members, member), nil
}

func thumbprintOf(members []string, member func(string) string) string {
	canonical := []byte{'{'}
	for index, name := range members {
		if index > 0 {
			canonical = append(canonical, ',')
		}
		value, _ := json.Marshal(member(name))
		canonical = append(canonical, fmt.Sprintf("%q:%s", name, value)...)
	}
	digest := sha256.Sum256(append(canonical, '}'))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// ES256: what a hardware security module signs with.
type es256Key struct{ public *ecdsa.PublicKey }

func parseES256(member func(string) string) (publicKey, error) {
	if member("crv") != "P-256" {
		return nil, errUnknownAlgorithm
	}
	x, errX := decodeSegment(member("x"))
	y, errY := decodeSegment(member("y"))
	if errX != nil || errY != nil || len(x) != 32 || len(y) != 32 {
		return nil, errors.New("invalid P-256 public key")
	}
	// crypto/ecdh refuses a point that is not on the curve.
	if _, err := ecdh.P256().NewPublicKey(append(append([]byte{4}, x...), y...)); err != nil {
		return nil, errors.New("invalid P-256 public key")
	}
	return es256Key{&ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}}, nil
}

func (key es256Key) algorithm() string { return "ES256" }

// The signature is r and s side by side (RFC 7518), not ASN.1.
func (key es256Key) verify(message, signature []byte) bool {
	if len(signature) != 64 {
		return false
	}
	digest := sha256.Sum256(message)
	r, s := new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])
	return ecdsa.Verify(key.public, digest[:], r, s)
}

type ed25519Key ed25519.PublicKey

func parseEd25519(member func(string) string) (publicKey, error) {
	if member("crv") != "Ed25519" {
		return nil, errUnknownAlgorithm
	}
	decoded, err := decodeSegment(member("x"))
	if err != nil || len(decoded) != ed25519.PublicKeySize {
		return nil, errors.New("invalid Ed25519 public key")
	}
	return ed25519Key(decoded), nil
}

func (key ed25519Key) algorithm() string { return "EdDSA" }

func (key ed25519Key) verify(message, signature []byte) bool {
	return len(signature) == ed25519.SignatureSize && ed25519.Verify(ed25519.PublicKey(key), message, signature)
}
