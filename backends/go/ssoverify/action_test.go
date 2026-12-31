package ssoverify

import (
	"encoding/json"
	"os"
	"testing"
)

// The vectors are the ones the server and the JavaScript SDK are tested with.
func TestHashActionMatchesTheServer(t *testing.T) {
	raw, err := os.ReadFile("../../../conformance/action-hash.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Action struct {
			Name   string         `json:"name"`
			Params map[string]any `json:"params"`
		} `json:"action"`
		Hash string `json:"hash"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) == 0 {
		t.Fatal("no vectors")
	}
	for _, vector := range vectors {
		for key, value := range vector.Action.Params {
			if number, ok := value.(float64); ok {
				vector.Action.Params[key] = int64(number)
			}
		}
		got, err := HashAction(vector.Action.Name, vector.Action.Params)
		if err != nil || got != vector.Hash {
			t.Fatalf("%s: got %s, %v", vector.Action.Name, got, err)
		}
	}
	for _, bad := range []any{1.5, nil, []string{"a"}, int64(1) << 53, "\xff"} {
		if _, err := HashAction("a", map[string]any{"v": bad}); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
}
