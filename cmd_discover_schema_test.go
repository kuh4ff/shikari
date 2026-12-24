package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core"
	"shikari/core/sessions"
)

func discoverSchemaTestScope() *core.Scope {
	return &core.Scope{
		Target:         "example.com",
		Bases:          []string{"https://example.com"},
		AllowedMethods: []string{"GET", "POST"},
	}
}

func seedDiscoverSchemaStore(t *testing.T, list []sessions.Session) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sessions.json")
	if err := sessions.NewStore(path).Save(list); err != nil {
		t.Fatal(err)
	}
	return path
}

func ownSession(target string) sessions.Session {
	return sessions.Session{
		Role:    "test-a",
		Target:  target,
		Cookies: []sessions.Cookie{{Name: "sid", Value: "dummy-a", Domain: "example.com", Path: "/"}},
		Headers: map[string]string{"Authorization": "Bearer dummy-a"},
	}
}

// Anonymous default stays anonymous; only --approve graphql
// (comma list or browse spelling) approves introspection.
func TestDiscoverSchemaAnonAndApproveGate(t *testing.T) {
	s := discoverSchemaTestScope()
	opts, err := discoverSchemaOptions([]string{"--deep"}, s)
	if err != nil || opts.Role != "" || opts.Approved || len(opts.Headers) != 0 {
		t.Fatalf("anon opts=%+v err=%v", opts, err)
	}
	opts, err = discoverSchemaOptions([]string{"--deep", "--approve", "osint,race"}, s)
	if err != nil || opts.Approved {
		t.Fatalf("non-graphql approve must not grant graphql: %+v err=%v", opts, err)
	}
	for _, args := range [][]string{
		{"--deep", "--approve", "graphql"},
		{"--deep", "--approve", "osint,graphql"},
		{"--deep", "--approve-graphql"},
	} {
		opts, err = discoverSchemaOptions(args, s)
		if err != nil || !opts.Approved || opts.Role != "" {
			t.Fatalf("args=%v opts=%+v err=%v", args, opts, err)
		}
	}
}

// Own-account fail-closed guards: every requested-but-unusable
// auth case errors; none falls back to anonymous.
func TestDiscoverSchemaAuthFailClosed(t *testing.T) {
	s := discoverSchemaTestScope()
	empty := seedDiscoverSchemaStore(t, nil)
	other := seedDiscoverSchemaStore(t, []sessions.Session{ownSession("other.example.net")})
	unbound := seedDiscoverSchemaStore(t, []sessions.Session{ownSession("")})
	past := time.Now().Add(-time.Hour)
	expiredSess := ownSession("example.com")
	expiredSess.IdentifiedAuthCookie = "sid"
	expiredSess.Cookies[0].Expires = &past
	expired := seedDiscoverSchemaStore(t, []sessions.Session{expiredSess})

	cases := []struct {
		name string
		args []string
		want string
	}{
		{"role without attestation", []string{"--deep", "--auth-role", "test-a", "--store", empty}, "--own-account"},
		{"attestation without role", []string{"--deep", "--own-account"}, "--auth-role"},
		{"auth without deep", []string{"--auth-role", "test-a", "--own-account", "--store", empty}, "--deep"},
		{"no stored session", []string{"--deep", "--auth-role", "test-a", "--own-account", "--store", empty}, "no stored session"},
		{"session bound elsewhere", []string{"--deep", "--auth-role", "test-a", "--own-account", "--store", other}, "no stored session"},
		{"unbound session", []string{"--deep", "--auth-role", "test-a", "--own-account", "--store", unbound}, "no target binding"},
		{"expired session", []string{"--deep", "--auth-role", "test-a", "--own-account", "--store", expired}, "expired"},
	}
	for _, tc := range cases {
		if _, err := discoverSchemaOptions(tc.args, s); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: err=%v want containing %q", tc.name, err, tc.want)
		}
		if err := validateDiscoverSchemaAuth(tc.args, s); err == nil {
			t.Fatalf("%s: early validation must also refuse", tc.name)
		}
	}
}

// Valid own session: role-tagged options with auth material
// and the GraphQL gate carried through.
func TestDiscoverSchemaOwnAccountWiring(t *testing.T) {
	s := discoverSchemaTestScope()
	store := seedDiscoverSchemaStore(t, []sessions.Session{ownSession("example.com")})
	args := []string{"--deep", "--auth-role", "test-a", "--own-account", "--store", store, "--approve", "graphql,osint"}
	if err := validateDiscoverSchemaAuth(args, s); err != nil {
		t.Fatal(err)
	}
	opts, err := discoverSchemaOptions(args, s)
	if err != nil {
		t.Fatal(err)
	}
	if opts.Role != "test-a" || !opts.Approved || opts.Session == nil {
		t.Fatalf("opts=%+v", opts)
	}
	if opts.Headers["Cookie"] != "sid=dummy-a" || opts.Headers["Authorization"] != "Bearer dummy-a" {
		t.Fatalf("headers=%v", opts.Headers)
	}
	banner := discoverSchemaBanner(opts)
	if !strings.Contains(banner, "role=test-a") || strings.Contains(banner, "dummy-a") {
		t.Fatalf("banner leaks or mislabels: %q", banner)
	}
	// Unbound legacy session works only with the explicit flag.
	unbound := seedDiscoverSchemaStore(t, []sessions.Session{ownSession("")})
	opts, err = discoverSchemaOptions([]string{"--deep", "--auth-role", "test-a", "--own-account", "--allow-unbound-session", "--store", unbound}, s)
	if err != nil || opts.Role != "test-a" || opts.Approved {
		t.Fatalf("unbound+flag opts=%+v err=%v", opts, err)
	}
}
