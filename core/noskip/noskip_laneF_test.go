package noskip

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestClassifyLaneF(t *testing.T) {
	cases := []struct {
		in   SkipInput
		want string
	}{
		{SkipInput{Item: "sslscan", ReasonCode: "tool-missing-wsl:kali-linux", CatalogKnown: true}, StateInstallWSL},
		{SkipInput{Item: "sslscan", ReasonCode: "tool-missing-wsl:unavailable", CatalogKnown: true}, StateBlockedWSL},
		{SkipInput{Item: "gxss", ReasonCode: "tool-missing-windows", CatalogKnown: true, SupportsCurrentOS: true}, StateInstallWindows},
		{SkipInput{Item: "nikto", ReasonCode: "tool-missing-windows", CatalogKnown: true, SupportsCurrentOS: false}, StateInstallWSL},
		{SkipInput{Item: "msfconsole", ReasonCode: "tool-missing-windows", CatalogKnown: false}, StateBlockedManual},
		{SkipInput{Item: "aircrack-ng", ReasonCode: "tool-missing-wsl:kali-linux", CatalogKnown: true, HardwareClass: true}, StateBlockedHardware},
		{SkipInput{Item: "h06", ReasonCode: "approve-gated", ConsentSaved: true}, StateConsentSaved},
		{SkipInput{Item: "h06", ReasonCode: "approve-gated"}, StateConsentAskOnce},
		{SkipInput{Item: "h05", ReasonCode: "blocked:config-missing", Note: "config/flows.json missing"}, StateConfigGenerate},
		{SkipInput{Item: "h42", ReasonCode: "blocked:config-missing", Note: "config/spec.yaml missing"}, StateConfigGenerate},
		{SkipInput{Item: "BC39", ReasonCode: "blocked:no-surface", Note: "no-surface", AlternateExists: true}, StateAlternate},
		{SkipInput{Item: "h01", ReasonCode: "blocked:no-session", AlternateExists: true}, StateAlternate},
		{SkipInput{Item: "h01", ReasonCode: "blocked:no-session"}, StateBlockedSession},
		{SkipInput{Item: "censys", ReasonCode: "blocked:key-missing"}, StateBlockedKey},
		{SkipInput{Item: "luna", ReasonCode: "blocked:luna-off", Note: "luna relay down"}, StateBlockedLuna},
		{SkipInput{Item: "s3", ReasonCode: "scope"}, StateScope},
		{SkipInput{Item: "sslscan", ReasonCode: "covered-by:testssl"}, StateCoveredBy},
		{SkipInput{Item: "x", ReasonCode: "blocked:budget"}, StateBlockedBudget},
		{SkipInput{Item: "x", ReasonCode: ""}, StateBlockedUnknown},
		{SkipInput{Item: "x", ReasonCode: "blocked:unspecified-reason"}, StateBlockedUnknown},
	}
	for _, c := range cases {
		r := Classify(c.in)
		if r.State != c.want {
			t.Errorf("%s (%s): state %q want %q", c.in.Item, c.in.ReasonCode, r.State, c.want)
		}
		if r.State == "skipped" || r.Action == "" {
			t.Errorf("%s: bare skip or empty action: %+v", c.in.Item, r)
		}
		if !r.AutoFix && r.UserAction == "" {
			t.Errorf("%s: not auto-fix but no single user action: %+v", c.in.Item, r)
		}
	}
}

func TestConsentStoreLaneF(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config", "consents.json")
	s, err := LoadConsents(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	hash := ScopeHash([]string{"b.example", "a.example"})
	if hash != ScopeHash([]string{"a.example", "b.example"}) {
		t.Fatal("scope hash must be order-independent")
	}
	if err := s.Grant("graphql", "a.example", hash, 0, now); err != nil {
		t.Fatal(err)
	}
	if !s.Has("graphql", "a.example", hash, now) {
		t.Fatal("saved consent not found")
	}
	if s.Has("graphql", "a.example", ScopeHash([]string{"other.example"}), now) {
		t.Fatal("scope change must re-ask")
	}
	if s.Has("graphql", "a.example", hash, now.Add(31*24*time.Hour)) {
		t.Fatal("expired consent must not grant")
	}
	// Exploitation gates are never saveable, at the store.
	for _, gate := range []string{"sqlmap-exploit", "commix", "crack", "bruteforce", "poison", "exploit", "made-up-gate"} {
		if err := s.Grant(gate, "a.example", hash, 0, now); err == nil {
			t.Errorf("gate %q must be refused as saveable consent", gate)
		}
	}
	// Reload from disk.
	s2, err := LoadConsents(path)
	if err != nil || !s2.Has("graphql", "a.example", hash, now) {
		t.Fatalf("reload lost consent: %v", err)
	}
	// Windows has no POSIX mode bits (Go reports 0666); the 0600
	// request is still made at write time. Mode assert is unix-only.
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
			t.Errorf("consents.json mode %v want 0600", info.Mode().Perm())
		}
	}
}

func TestEnsureDefaultConfigsLaneF(t *testing.T) {
	dir := t.TempDir()
	gen, err := EnsureDefaultConfigs(dir, []string{"/api/a", "/api/a", "/login"}, []string{"https://a.example/transfer"})
	if err != nil {
		t.Fatal(err)
	}
	if len(gen) != 3 {
		t.Fatalf("want 3 config records, got %+v", gen)
	}
	flows, _ := os.ReadFile(filepath.Join(dir, "config", "flows.json"))
	if !strings.Contains(string(flows), "generated") {
		t.Error("flows.json must carry the generated label")
	}
	spec, _ := os.ReadFile(filepath.Join(dir, "config", "spec.yaml"))
	if strings.Count(string(spec), "/api/a:") != 1 {
		t.Errorf("spec paths must dedup:\n%s", spec)
	}
	if _, err := os.Stat(filepath.Join(dir, "config", "race-targets.json")); !os.IsNotExist(err) {
		t.Error("race candidates must NOT auto-promote to race-targets.json")
	}
	// User config is never overwritten.
	userFlows := []byte(`[{"name":"mine"}]`)
	_ = os.WriteFile(filepath.Join(dir, "config", "flows.json"), userFlows, 0o644)
	if _, err := EnsureDefaultConfigs(dir, nil, nil); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "config", "flows.json"))
	if string(after) != string(userFlows) {
		t.Error("user flows.json overwritten")
	}
}

func TestCoverageHolesLaneF(t *testing.T) {
	res := []Resolution{
		Classify(SkipInput{Item: "gxss", ReasonCode: "tool-missing-windows", CatalogKnown: true, SupportsCurrentOS: true}),
		Classify(SkipInput{Item: "h01", ReasonCode: "blocked:no-session"}),
		Classify(SkipInput{Item: "censys", ReasonCode: "blocked:key-missing"}),
		Classify(SkipInput{Item: "h01", ReasonCode: "blocked:no-session"}), // dup
		Classify(SkipInput{Item: "s3", ReasonCode: "scope"}),
	}
	holes := HolesFromResolutions(res)
	if len(holes) != 2 {
		t.Fatalf("want 2 distinct holes, got %+v", holes)
	}
	dir := t.TempDir()
	banner, err := WriteCoverageHoles(dir, holes)
	if err != nil || !strings.Contains(banner, "2 distinct") {
		t.Fatalf("banner %q err %v", banner, err)
	}
	banner, err = WriteCoverageHoles(dir, nil)
	if err != nil || banner != "" {
		t.Fatalf("empty holes: banner %q err %v", banner, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "coverage-holes.json")); err != nil {
		t.Fatal("coverage-holes.json must always exist")
	}
}
