package discovery

import (
	"strings"
	"testing"

	"shikari/core"
)

// RunToolVariant scope fail-closed: nil scope, out-of-scope
// host, out-of-scope URL target and argv/tool mismatch all
// refuse before any launch. An in-scope target with a
// missing binary is a named skip, never a fake ran.
func TestRunToolVariantScopeFailClosed(t *testing.T) {
	scope := &core.Scope{Target: "example.test", InScope: []string{"*.example.test"}}
	cases := []struct {
		name  string
		scope *core.Scope
		host  string
		tool  string
		argv  []string
	}{
		{"nil scope", nil, "example.test", "httpx", []string{"httpx", "-u", "https://example.test"}},
		{"oos host", scope, "outside.invalid", "httpx", []string{"httpx"}},
		{"oos url", scope, "https://outside.invalid/path", "katana", []string{"katana"}},
		{"empty host", scope, "", "httpx", []string{"httpx"}},
		{"argv mismatch", scope, "example.test", "httpx", []string{"katana"}},
		{"empty argv", scope, "example.test", "httpx", nil},
		{"empty tool", scope, "example.test", "", []string{""}},
	}
	for _, tc := range cases {
		out, st := RunToolVariant(tc.scope, t.TempDir(), tc.host, tc.tool, tc.argv, "", 60)
		if out != nil || st.Found || st.Ran {
			t.Fatalf("%s: out=%q status=%+v, want not launched", tc.name, out, st)
		}
		if st.Status != "skipped" || !strings.Contains(st.Note, "not launched") {
			t.Fatalf("%s: status=%+v, want skipped/not launched named", tc.name, st)
		}
	}
}

func TestRunToolVariantMissingToolNamedSkip(t *testing.T) {
	scope := &core.Scope{Target: "example.test", InScope: []string{"*.example.test"}}
	tool := "shikari-nonexistent-tool-lanec"
	for _, stdin := range []string{"", "api.example.test\n"} {
		out, st := RunToolVariant(scope, t.TempDir(), "https://api.example.test/x",
			tool, []string{tool, "-silent"}, stdin, 60)
		if st.Found || st.Ran || len(out) != 0 {
			t.Fatalf("stdin=%q: out=%q status=%+v, want missing-tool skip", stdin, out, st)
		}
	}
}

func TestVariantTargetHost(t *testing.T) {
	cases := map[string]string{
		"example.test":                 "example.test",
		"API.Example.Test.":            "api.example.test",
		"example.test:8443":            "example.test",
		"https://api.example.test/x?y": "api.example.test",
		"http://example.test:8080/":    "example.test",
		"":                             "",
		"https://":                     "",
	}
	for in, want := range cases {
		if got := variantTargetHost(in); got != want {
			t.Fatalf("variantTargetHost(%q)=%q, want %q", in, got, want)
		}
	}
}
