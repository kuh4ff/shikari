package external

import (
	"strings"
	"testing"

	"shikari/core"
)

// phase374 integrate B4-B6 regression tests.
func TestBatch456AirixssParserAndParam(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com"}}
	if _, ok := parseAirixssLine("https://example.com/?q=confirm(1)", s); ok {
		t.Fatal("bare URL must not be an airixss hit")
	}
	if _, ok := parseAirixssLine("Vulnerable - https://example.com/?q=other", s); ok {
		t.Fatal("markerless Vulnerable line must not be a hit")
	}
	if u, ok := parseAirixssLine("\x1b[1;31mVulnerable - https://example.com/?q=confirm(1)\x1b[0m", s); !ok || !strings.Contains(u, "confirm(1)") {
		t.Fatalf("real hit rejected: %q %v", u, ok)
	}
	got := replaceFirstParamValue("https://example.com/?z=1&a=2", "MARK")
	if !strings.Contains(got, "z=MARK") || strings.Contains(got, "a=MARK") {
		t.Fatalf("first param in URL order must be replaced, got %s", got)
	}
}

func TestBatch456NosqliVerdict(t *testing.T) {
	if ok, _, _ := parseNosqli("Found boolean based NoSQL Injection\nnot vulnerable"); ok {
		t.Fatal("negative must win over positive substring")
	}
	if ok, detail, _ := parseNosqli("Found Error based NoSQL Injection:"); ok || !strings.Contains(detail, "not confirmed") {
		t.Fatalf("error-based must not confirm: %v %s", ok, detail)
	}
	if ok, _, _ := parseNosqli("Found boolean based NoSQL Injection:"); !ok {
		t.Fatal("boolean differential must confirm")
	}
}

func TestBatch456MapCIDRRefusesSlash0(t *testing.T) {
	if _, skip, err := ExpandCIDRs([]string{"0.0.0.0/0"}, t.TempDir(), nil); err != nil || !strings.Contains(skip, "no valid") {
		t.Fatalf("/0 must be refused before expansion: skip=%q err=%v", skip, err)
	}
}
