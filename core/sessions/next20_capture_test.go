package sessions

import "testing"

func TestNext20PickStorageTokenDeterministicAccessOverRefresh(t *testing.T) {
	tokens := map[string]string{
		"refresh_token": "r",
		"access_token":  "a",
		"csrf_token":    "c",
		"theme":         "dark",
	}
	for i := 0; i < 50; i++ {
		name, val := PickStorageToken(tokens)
		if name != "access_token" || val != "a" {
			t.Fatalf("run %d picked %s=%s, want access_token", i, name, val)
		}
	}
	if name, _ := PickStorageToken(map[string]string{"theme": "dark"}); name != "" {
		t.Fatalf("non-auth storage must pick nothing, got %s", name)
	}
	// Refresh alone is still captured (better than nothing) but
	// never beats an access token.
	if name, _ := PickStorageToken(map[string]string{"refresh_token": "r"}); name != "refresh_token" {
		t.Fatalf("refresh-only pick: %s", name)
	}
}
