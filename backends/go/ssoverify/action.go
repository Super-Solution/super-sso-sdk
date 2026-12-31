package ssoverify

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf8"
)

// HashAction hashes an operation the way Super SSO does, for comparison with
// DelegatedPrincipal.ActionHash.
//
// Build name and params from what is about to be executed, never from what the
// caller says was approved. A param is a string, bool, int or int64.
func HashAction(name string, params map[string]any) (string, error) {
	if params == nil {
		params = map[string]any{}
	}
	for key, value := range params {
		switch v := value.(type) {
		case bool:
		case int:
			if !safeInteger(int64(v)) {
				return "", fmt.Errorf("param %q is outside 2^53", key)
			}
		case int64:
			if !safeInteger(v) {
				return "", fmt.Errorf("param %q is outside 2^53", key)
			}
		case string:
			// encoding/json would quietly replace the bad bytes.
			if !utf8.ValidString(v) {
				return "", fmt.Errorf("param %q is not valid UTF-8", key)
			}
		default:
			return "", fmt.Errorf("param %q must be a string, bool, int or int64", key)
		}
	}
	if name == "" {
		return "", errors.New("an action needs a name")
	}
	var canonical bytes.Buffer
	encoder := json.NewEncoder(&canonical)
	encoder.SetEscapeHTML(false)
	// Map keys are written sorted, and "name" sorts before "params".
	if err := encoder.Encode(map[string]any{"name": name, "params": params}); err != nil {
		return "", err
	}
	sum := sha256.Sum256(bytes.TrimSuffix(canonical.Bytes(), []byte("\n")))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func safeInteger(v int64) bool {
	const limit = 1<<53 - 1
	return v >= -limit && v <= limit
}
