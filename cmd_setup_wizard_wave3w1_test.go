package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
)

// Wave3-W1 fail-first: setup wizard state machine, signal
// verdicts, distinct-session hash compare, OAST URL parse,
// CA status parse. No secret values anywhere in these tests
// (cookie fixtures are fake labels, never printed by the code).

func TestWave3W1SetupStateMachine(t *testing.T) {
	home := t.TempDir()
	st := newSetupState()
	if st.Complete {
		t.Fatal("fresh state must be incomplete")
	}
	// Every step starts pending; recording a FAIL keeps the
	// wizard incomplete (re-runnable), PASS/WARN/SKIP are
	// terminal for completeness.
	for _, def := range setupStepDefs {
		if got := st.Steps[def.ID].Status; got != "PENDING" {
			t.Fatalf("step %s initial = %q, want PENDING", def.ID, got)
		}
	}
	for _, def := range setupStepDefs {
		st.record(def.ID, "PASS", "ok")
	}
	if !st.Complete {
		t.Fatal("all PASS must complete the wizard")
	}
	st.record("oast", "FAIL", "callback not observed")
	if st.Complete {
		t.Fatal("a FAIL step must make the wizard incomplete again")
	}
	st.record("oast", "SKIP", "operator skipped")
	if !st.Complete {
		t.Fatal("SKIP is terminal: wizard complete with honest skip")
	}
	if err := saveSetupState(home, st); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadSetupState(home)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Complete || loaded.Steps["oast"].Status != "SKIP" {
		t.Fatalf("round-trip state = %+v", loaded)
	}
	if setupIncomplete(home) {
		t.Fatal("complete state must not read as incomplete")
	}
	// Missing state file = incomplete (TUI offers the wizard).
	if !setupIncomplete(t.TempDir()) {
		t.Fatal("missing setup state must be incomplete")
	}
	// Corrupt state file = incomplete, never a crash, never
	// silently "complete".
	bad := t.TempDir()
	if err := os.MkdirAll(filepath.Join(bad, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(setupStatePath(bad), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !setupIncomplete(bad) {
		t.Fatal("corrupt setup state must be incomplete")
	}
}

func TestWave3W1SignalVerdicts(t *testing.T) {
	// Worst-of aggregation: FAIL > WARN > PASS; SKIP only when
	// everything skipped.
	cases := []struct {
		in   []string
		want string
	}{
		{[]string{"PASS", "PASS"}, "PASS"},
		{[]string{"PASS", "WARN"}, "WARN"},
		{[]string{"WARN", "FAIL"}, "FAIL"},
		{[]string{"SKIP", "SKIP"}, "SKIP"},
		{[]string{"SKIP", "PASS"}, "PASS"},
		{[]string{"SKIP", "WARN"}, "WARN"},
		{nil, "WARN"},
	}
	for _, c := range cases {
		if got := worstSignal(c.in...); got != c.want {
			t.Errorf("worstSignal(%v) = %q, want %q", c.in, got, c.want)
		}
	}
	// Every non-PASS signal must carry an exact fix.
	sig := setupSignal{Name: "oast", Status: "FAIL", Detail: "no callback", Fix: "run `shikari setup --oast-managed`"}
	line := renderSetupSignal(sig)
	if !strings.Contains(line, "[FAIL]") || !strings.Contains(line, "fix:") {
		t.Fatalf("rendered signal missing verdict/fix: %q", line)
	}
}

func TestWave3W1DistinctSessions(t *testing.T) {
	a := core.Session{Role: "test-a", Cookie: "session=aaa111; theme=dark"}
	b := core.Session{Role: "test-b", Cookie: "theme=dark; session=bbb222"}
	same := core.Session{Role: "test-b", Cookie: "theme=dark; session=aaa111"}
	// Order-insensitive: same pairs in another order are the
	// SAME session (the guest-vs-guest lesson).
	reordered := core.Session{Role: "test-b", Cookie: "theme=dark;session=aaa111"}
	if !sessionsDistinct(a, b) {
		t.Fatal("different cookie values must be distinct")
	}
	if sessionsDistinct(a, same) {
		t.Fatal("identical cookie values must NOT be distinct")
	}
	if sessionsDistinct(a, reordered) {
		t.Fatal("reordered identical cookies must NOT be distinct")
	}
	// Structured form hashes the same way.
	sa := core.Session{Role: "test-a", Cookies: []core.SessionCookie{{Name: "session", Value: "aaa111"}}}
	sb := core.Session{Role: "test-b", Cookies: []core.SessionCookie{{Name: "session", Value: "aaa111"}}}
	if sessionsDistinct(sa, sb) {
		t.Fatal("structured identical cookies must NOT be distinct")
	}
	// The verdict never prints a cookie value.
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	data := `[{"role":"test-a","cookie":"session=aaa111"},{"role":"test-b","cookie":"session=aaa111"}]`
	if err := os.WriteFile(filepath.Join(home, "config", "sessions.json"), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	sig := sessionsSignal(home)
	if sig.Status != "FAIL" {
		t.Fatalf("same-cookie sessions signal = %+v, want FAIL", sig)
	}
	if strings.Contains(sig.Detail+sig.Fix, "aaa111") {
		t.Fatal("sessions signal leaked a cookie value")
	}
	if !strings.Contains(sig.Detail, "guest") {
		t.Fatalf("same-cookie detail must name the guest-vs-guest trap: %q", sig.Detail)
	}
	// Missing sessions = WARN with capture guidance, not FAIL.
	sig = sessionsSignal(t.TempDir())
	if sig.Status != "WARN" || !strings.Contains(sig.Fix, "proxy") {
		t.Fatalf("missing sessions signal = %+v, want WARN + proxy fix", sig)
	}
}

func TestWave3W1OASTURLParse(t *testing.T) {
	// interactsh-client banner lines (shape only, fake host).
	out := "ProjectDiscovery interactsh-client\n" +
		"[INF] Listing 1 payload for OAST Server\n" +
		"[INF] c8fake123.oast.live\n" +
		"[INF] https://c8fake123.oast.live\n"
	got := parseInteractshURL(out)
	if got != "https://c8fake123.oast.live" {
		t.Fatalf("parseInteractshURL = %q", got)
	}
	// Bare host line without scheme still parses.
	if got := parseInteractshURL("[INF] abc123.oast.fun\n"); got != "https://abc123.oast.fun" {
		t.Fatalf("bare host parse = %q", got)
	}
	// No URL = empty, never invented.
	if got := parseInteractshURL("starting client...\n"); got != "" {
		t.Fatalf("no-URL parse = %q, want empty", got)
	}
	// config/oast.yaml collaborator line (provisioner format).
	if got := core.ParseOASTYAML("# comment\ncollaborator: https://x.oast.live\n"); got != "https://x.oast.live" {
		t.Fatalf("ParseOASTYAML collaborator = %q", got)
	}
	if got := core.ParseOASTYAML("\n# only comments\n"); got != "" {
		t.Fatalf("ParseOASTYAML empty = %q", got)
	}
	// Resolver precedence: env > config/oast.yaml > scope value.
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "config", "oast.yaml"),
		[]byte("collaborator: https://file.oast.live\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHIKARI_OAST_URL", "")
	if url, src := core.ResolveOASTURLAt(home, "https://scope.oast.live"); url != "https://file.oast.live" || src != "oast.yaml" {
		t.Fatalf("oast.yaml must beat scope: %q %q", url, src)
	}
	t.Setenv("SHIKARI_OAST_URL", "https://env.oast.live")
	if url, src := core.ResolveOASTURLAt(home, "https://scope.oast.live"); url != "https://env.oast.live" || src != "env" {
		t.Fatalf("env must win: %q %q", url, src)
	}
	t.Setenv("SHIKARI_OAST_URL", "")
	if url, src := core.ResolveOASTURLAt(t.TempDir(), "https://scope.oast.live"); url != "https://scope.oast.live" || src != "scope" {
		t.Fatalf("scope fallback: %q %q", url, src)
	}
}

func TestWave3W1CAStatusParse(t *testing.T) {
	thumb := "0837A13B3371BA4C91A82232A222A2DDBC325A57"
	// certutil-style output.
	certutil := "Root \"Trusted Root Certification Authorities\"\n" +
		"================ Certificate 0 ================\n" +
		"Serial Number: 1a2b\n" +
		"Subject: CN=SHIKARI Intercept CA (local, do not trust outside this machine)\n" +
		"Cert Hash(sha1): 08 37 a1 3b 33 71 ba 4c 91 a8 22 32 a2 22 a2 dd bc 32 5a 57\n"
	if !caStoreContains(certutil, thumb) {
		t.Fatal("certutil spaced thumbprint must match")
	}
	// PowerShell marker output.
	if !caStoreContains("SHIKARI_CA_TRUSTED=1\n", thumb) {
		t.Fatal("trusted marker must parse")
	}
	if caStoreContains("SHIKARI_CA_TRUSTED=0\n", thumb) {
		t.Fatal("untrusted marker must not parse as trusted")
	}
	if caStoreContains(certutil, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") {
		t.Fatal("different thumbprint must not match")
	}
	if caStoreContains("", thumb) {
		t.Fatal("empty store output must not match")
	}
	// Subject/thumbprint formatting from a generated CA in a
	// temp home (never the real trust store).
	home := t.TempDir()
	info, err := ensureCAInfo(home)
	if err != nil {
		t.Fatal(err)
	}
	if len(info.Thumbprint) != 40 || !strings.Contains(info.Subject, "SHIKARI") {
		t.Fatalf("CA info = %+v", info)
	}
	if _, err := os.Stat(info.CERPath); err != nil {
		t.Fatalf("DER .cer must be written for Import-Certificate: %v", err)
	}
	if _, err := os.Stat(info.PEMPath); err != nil {
		t.Fatalf("PEM must exist: %v", err)
	}
}

func TestWave3W1ParseSetupArgs(t *testing.T) {
	opts, err := parseSetupArgs([]string{
		"--non-interactive", "--target", "example.com", "--authorize",
		"--skip", "wsl,tools", "--oast-managed", "--oast-install",
		"--key-from-env", "gitlab=MY_GITLAB_TOKEN", "--keys-test",
		"--ai-provider", "agentrouter", "--ai-model", "m1",
		"--tools-install", "category:recon", "--probe",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !opts.nonInteractive || opts.target != "example.com" || !opts.authorize ||
		!opts.skip["wsl"] || !opts.oastManaged || !opts.oastInstall ||
		opts.keyFromEnv["gitlab"] != "MY_GITLAB_TOKEN" || !opts.keysTest ||
		opts.aiProvider != "agentrouter" || opts.toolsInstall != "category:recon" || !opts.probe {
		t.Fatalf("parsed opts = %+v", opts)
	}
	if _, err := parseSetupArgs([]string{"--skip", "bogus-step"}); err == nil {
		t.Fatal("unknown skip step must error")
	}
	if _, err := parseSetupArgs([]string{"--bogus-flag"}); err == nil {
		t.Fatal("unknown flag must error, never silently ignore")
	}
	if _, err := parseSetupArgs([]string{"--key-from-env", "noequals"}); err == nil {
		t.Fatal("malformed --key-from-env must error")
	}
}

func TestWave3W1KeysFreeFirstOrder(t *testing.T) {
	// Free identities walk first; families (no single key) last.
	order := setupKeysWalkOrder()
	if len(order) == 0 || order[0] != "gitlab" {
		t.Fatalf("walk order must start with gitlab (free): %v", order)
	}
	seen := map[string]bool{}
	for _, id := range order {
		if seen[id] {
			t.Fatalf("duplicate identity in walk order: %s", id)
		}
		seen[id] = true
	}
	if order[len(order)-1] != "cloud" {
		t.Fatalf("cloud family identity must walk last: %v", order)
	}
}
