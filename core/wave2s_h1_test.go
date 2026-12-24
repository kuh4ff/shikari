package core

import "testing"

// Wave-2 Worker S: no personal HackerOne username default. An
// unset h1_user resolves to "" (no header) with guidance at the
// CLI layer, never to a hardcoded person's handle.
func TestWave2SH1UserNoPersonalDefault(t *testing.T) {
	t.Setenv(H1UserEnv, "")
	user, source := ResolveH1User("")
	if user != "" || source != "unset" {
		t.Fatalf("ResolveH1User(\"\") = (%q, %q), want (\"\", \"unset\")", user, source)
	}
	if got := H1HeaderValue(""); got != "" {
		t.Fatalf("H1HeaderValue(\"\") = %q, want empty (no header)", got)
	}
	if user, source := ResolveH1User("alice"); user != "alice" || source != "scope" {
		t.Fatalf("scope user = (%q, %q), want alice/scope", user, source)
	}
}
