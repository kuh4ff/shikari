package discovery

import (
	"os"
	"path/filepath"
	"testing"
)

// ExtractJSRoutes (plan/50): quoted page paths in a chunk are app
// routes; Next.js internals, API paths, file paths and one-letter
// segments are not.
func TestExtractJSRoutes(t *testing.T) {
	body := `const a="/login"; const b=href:"/dashboard"; router.push('/register');
		const c="/about"; const d="/contact"; const e="/how-it-works";
		const f="/_next/static/chunks/abc.js"; const g="/_head"; const h="/_not-found";
		const i="/api/v1"; const j="/api/v1/auth/login"; const k="/a/b"; const l="/a/i";
		const m="/v1/projects"; const n="/favicon.ico"; const o="/icons/icon-192.png";
		const p="/privacy"; const q="/terms"; const r="/feedback"; const s="/login";`
	got := ExtractJSRoutes(body)
	want := []string{"/about", "/contact", "/dashboard", "/feedback", "/how-it-works",
		"/login", "/privacy", "/register", "/terms", "/v1/projects"}
	if len(got) != len(want) {
		t.Fatalf("want %v, got %v", want, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("want %v, got %v", want, got)
		}
	}
	// /v1/projects passes the shape filter (it is an SDK path, not
	// a page) — live verification in RunDeepJS is what rejects it.
	// The filter's job is only to keep the verification list short.
	if got := ExtractJSRoutes(`x="/deals"; y="/deal/123";`); len(got) != 2 {
		t.Fatalf("want /deals + /deal/123, got %v", got)
	}
	// "/auth" is a valid shape — extraction includes it and live
	// verification decides (it 404s on kuashal.tech, so it is
	// rejected there, never inventoried).
	if got := ExtractJSRoutes(`x="/_tree"; y="/auth/";`); len(got) != 1 || got[0] != "/auth" {
		t.Fatalf("want [/auth] from internals+auth, got %v", got)
	}
}

// EndpointKind splits inventory rows into routes, API and static
// assets (plan/50): chunks are not endpoints.
func TestEndpointKind(t *testing.T) {
	cases := []struct{ path, proto, want string }{
		{"/", "", "route"},
		{"/login", "", "route"},
		{"/dashboard", "", "route"},
		{"/api/v1/auth/login", "", "api"},
		{"/api/v1/ws/{id}", "websocket", "api"},
		{"/graphql", "graphql", "api"},
		{"/api/export.csv", "", "api"},
		{"/_next/static/chunks/abc123.js", "", "static"},
		{"/_next/static/chunks/abc123.css", "", "static"},
		{"/static/app.js", "", "static"},
		{"/app.js", "", "static"},
		{"/icons/icon-192.png", "", "static"},
		{"/manifest.json", "", "static"},
		{"/favicon.ico", "", "static"},
		{"/robots.txt", "", "static"},
		{"/sw.js", "", "static"},
		{"/cdn-cgi/l/email-protection", "", "static"},
		{"/cdn-cgi/scripts/5c5dd728/cloudflare-static/email-decode.min.js", "", "static"},
		{"/beacon.min.js/vce701823e78c4301a35b7e07294d87301792088814092", "", "static"},
	}
	for _, tc := range cases {
		if got := EndpointKind(tc.path, tc.proto); got != tc.want {
			t.Errorf("EndpointKind(%q, %q) = %q, want %q", tc.path, tc.proto, got, tc.want)
		}
	}
}

func TestEndpointCounts(t *testing.T) {
	inv := Inventory{Target: "kuashal.tech", Endpoints: []Endpoint{
		{Path: "/", Kind: "route"},
		{Path: "/login", Kind: "route"},
		{Path: "/api/v1/auth/login", Kind: "api"},
		{Path: "/_next/static/chunks/a.js", Kind: "static"},
		{Path: "/_next/static/chunks/b.css", Kind: "static"},
		// No Kind (old file): classified from the path.
		{Path: "/dashboard"},
		{Path: "/icons/icon-192.png"},
	}}
	nonStatic, total, static := inv.EndpointCounts()
	if nonStatic != 4 || total != 7 || static != 3 {
		t.Fatalf("want (4, 7, 3), got (%d, %d, %d)", nonStatic, total, static)
	}
}

// ResolveToolPath (plan/50): PATH first, then $SHIKARI_TOOLS_DIR
// and ~/workspace/bin. A tool that lives only in the fallback dir
// must resolve; a tool nowhere must not.
func TestResolveToolPathFallback(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "katana")
	// A PE fake: on Windows a bare shell script is not a runnable
	// binary (audit P0), so tools.Resolve must not return it.
	pe := append([]byte("MZ"), make([]byte, 126)...)
	if err := os.WriteFile(fake, pe, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv("SHIKARI_TOOLS_DIR", dir)
	// Bundled dir now ships a real katana (plan/54) and resolves
	// first — point it at an empty dir so the fallback is exercised.
	t.Setenv("SHIKARI_TOOLS_BUNDLED_DIR", t.TempDir())
	if p, ok := ResolveToolPath("katana"); !ok || p != fake {
		t.Fatalf("want %q, got %q, %v", fake, p, ok)
	}
	if _, ok := ResolveToolPath("definitely-not-a-tool"); ok {
		t.Fatal("want missing tool to stay missing")
	}
}
