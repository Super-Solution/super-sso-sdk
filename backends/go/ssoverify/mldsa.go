//go:build go1.27

package ssoverify

import (
	"crypto/mldsa"
	"errors"
)

// ML-DSA-65 (FIPS 204, as RFC 9964 puts it in a JWK): signatures a quantum
// computer cannot forge. The standard library has it since Go 1.27; built with
// an older one, this package skips such keys.
func init() {
	keyTypes["AKP"] = keyType{
		members:  []string{"alg", "kty", "pub"},
		required: []string{"pub"},
		parse:    parseMLDSA65,
	}
}

type mldsaKey struct{ public *mldsa.PublicKey }

func parseMLDSA65(member func(string) string) (publicKey, error) {
	if member("alg") != "ML-DSA-65" {
		return nil, errUnknownAlgorithm
	}
	decoded, err := decodeSegment(member("pub"))
	if err != nil {
		return nil, errors.New("invalid ML-DSA-65 public key")
	}
	public, err := mldsa.NewPublicKey(mldsa.MLDSA65(), decoded)
	if err != nil {
		return nil, errors.New("invalid ML-DSA-65 public key")
	}
	return mldsaKey{public}, nil
}

func (key mldsaKey) algorithm() string { return "ML-DSA-65" }

func (key mldsaKey) verify(message, signature []byte) bool {
	return mldsa.Verify(key.public, message, signature, nil) == nil
}
