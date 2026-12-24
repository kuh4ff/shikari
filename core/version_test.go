package core

// Wave-2 Worker L: the User-Agent version is single-sourced from
// core.Version, which main stamps from -X main.version at startup.
// Before this the literal was repeated in six places and no build
// could change it.

import "testing"

func TestUserAgentSingleSource(t *testing.T) {
	old := Version
	defer func() { Version = old }()
	if Version == "" {
		t.Fatal("default Version must be non-empty")
	}
	Version = "9.9.9-test"
	if got, want := UserAgent(), "SHIKARI/9.9.9-test (own-site testing)"; got != want {
		t.Errorf("UserAgent() = %q, want %q", got, want)
	}
}
