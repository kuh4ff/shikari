package strategy

// Brain v2 Phase C C2 tests: Strategy.Fragments rendering,
// ApplyFragments safety filters, Engine.Store() (DESIGN.md §5.5),
// and the strategy-selection contract the hooked runners rely on
// (a strategy changes the invocation when its profile defines
// argv fragments; otherwise selection + audit still happen and
// the argv is unchanged).
import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core/store"
)

func TestFragmentsRendered(t *testing.T) {
	e := mustEngine(t, nil, allApprovals())
	ctx := InvocationContext{Tool: "subfinder", Phase: "discover", Target: "example.test", TargetType: "unknown", RunID: "run-c2", Index: 0}
	s, err := e.Select("subfinder", ctx)
	if err != nil {
		t.Fatalf("Select subfinder: %v", err)
	}
	if len(s.Fragments) == 0 {
		t.Fatalf("subfinder strategy has no Fragments (profile defines -all/-t/-timeout/-r fragments)")
	}
	// Fragments are a suffix of Argv (base_argv excluded).
	if len(s.Argv) < len(s.Fragments) {
		t.Fatalf("Argv %v shorter than Fragments %v", s.Argv, s.Fragments)
	}
	tail := s.Argv[len(s.Argv)-len(s.Fragments):]
	if strings.Join(tail, " ") != strings.Join(s.Fragments, " ") {
		t.Errorf("Fragments %v are not the Argv suffix %v", s.Fragments, tail)
	}
	for _, tok := range s.Fragments {
		if strings.Contains(tok, "{") {
			t.Errorf("fragment token %q still carries a placeholder", tok)
		}
	}
	// A no-fragment profile renders nil Fragments (whois: the
	// strategy varies timing/validation only, no argv).
	s2, err := e.Select("whois", InvocationContext{Tool: "whois", Phase: "discover", Target: "example.test", TargetType: "unknown", RunID: "run-c2", Index: 0})
	if err != nil {
		t.Fatalf("Select whois: %v", err)
	}
	if len(s2.Fragments) != 0 {
		t.Errorf("whois Fragments %v, want none (profile defines no argv fragments)", s2.Fragments)
	}
	// StrategyFromVariants (history promotion) also fills Fragments.
	promoted, ok := e.strategyFromVariants("subfinder", ctx, s.Seed, s.Variants)
	if !ok {
		t.Fatalf("strategyFromVariants(subfinder) rejected the recorded variants")
	}
	if len(promoted.Fragments) == 0 {
		t.Errorf("promoted strategy has no Fragments")
	}
}

func TestApplyFragments(t *testing.T) {
	strat := func(frags ...string) *Strategy {
		return &Strategy{Tool: "x", Fragments: frags}
	}
	// Nil strat: base argv byte-identical (§4.5 fallback).
	base := []string{"subfinder", "-d", "example.test", "-silent", "-json"}
	if got := ApplyFragments(base, nil); strings.Join(got, " ") != strings.Join(base, " ") {
		t.Errorf("nil strat changed argv: %v", got)
	}
	// Empty fragments: unchanged.
	if got := ApplyFragments(base, strat()); len(got) != len(base) {
		t.Errorf("empty fragments changed argv: %v", got)
	}
	// Plain fragments append in order. Flow P0 guard: a
	// concurrency fragment absent from base is clamped to the
	// ceiling (2), never the profile's vendor value (50).
	got := ApplyFragments(base, strat("-all", "-t", "50"))
	if want := "subfinder -d example.test -silent -json -all -t 2"; strings.Join(got, " ") != want {
		t.Errorf("appended argv %q, want %q", strings.Join(got, " "), want)
	}
	// Colliding flag: the runner's explicit value wins, the
	// fragment flag + value are dropped.
	got = ApplyFragments([]string{"subfinder", "-d", "example.test", "-t", "10"}, strat("-t", "50", "-all"))
	if want := "subfinder -d example.test -t 10 -all"; strings.Join(got, " ") != want {
		t.Errorf("collision argv %q, want %q", strings.Join(got, " "), want)
	}
	// Placeholder OAST host: the -b flag + URL are dropped, the
	// rest of the fragments still apply.
	got = ApplyFragments([]string{"dalfox", "url", "https://example.test/?q=1"}, strat("--waf-evasion", "-b", "https://oast.example/callback"))
	if want := "dalfox url https://example.test/?q=1 --waf-evasion"; strings.Join(got, " ") != want {
		t.Errorf("oast argv %q, want %q", strings.Join(got, " "), want)
	}
	// Unresolved placeholder token: dropped.
	got = ApplyFragments([]string{"tool"}, strat("--data", "{post_data}"))
	if want := "tool --data"; strings.Join(got, " ") != want {
		t.Errorf("placeholder argv %q, want %q", strings.Join(got, " "), want)
	}
	// Unresolvable wordlist: the -w pair is dropped.
	got = ApplyFragments([]string{"gobuster", "dir", "-u", "https://example.test"}, strat("-w", "no-such-wordlist.txt", "-x", "php"))
	if want := "gobuster dir -u https://example.test -x php"; strings.Join(got, " ") != want {
		t.Errorf("wordlist argv %q, want %q", strings.Join(got, " "), want)
	}
	// "=" collision: a base "--technique=BEUSTQ" blocks a
	// "--technique B" fragment (flag NAME comparison).
	got = ApplyFragments([]string{"sqlmap", "-u", "https://example.test/?id=1", "--technique=BEUSTQ"}, strat("--technique", "B", "--level", "2"))
	if want := "sqlmap -u https://example.test/?id=1 --technique=BEUSTQ --level 2"; strings.Join(got, " ") != want {
		t.Errorf("equals-collision argv %q, want %q", strings.Join(got, " "), want)
	}
	// "=" fragment vs space-form base: also a collision.
	got = ApplyFragments([]string{"sqlmap", "-u", "https://example.test/?id=1", "--technique", "BEUSTQ"}, strat("--technique=B"))
	if want := "sqlmap -u https://example.test/?id=1 --technique BEUSTQ"; strings.Join(got, " ") != want {
		t.Errorf("equals-fragment argv %q, want %q", strings.Join(got, " "), want)
	}
	// Resolvable wordlist: the -w pair is kept.
	dir := t.TempDir()
	wl := filepath.Join(dir, "common.txt")
	if err := os.WriteFile(wl, []byte("admin\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHIKARI_WORDLISTS", dir)
	got = ApplyFragments([]string{"gobuster", "dir", "-u", "https://example.test"}, strat("-w", "common.txt"))
	if want := "gobuster dir -u https://example.test -w common.txt"; strings.Join(got, " ") != want {
		t.Errorf("wordlist argv %q, want %q", strings.Join(got, " "), want)
	}
	// C2 Batch 5 — duplicate bare word: a fragment bare word
	// already in the base argv is dropped (the runner already
	// set that subcommand/positional; appending it at the end
	// would corrupt the invocation).
	got = ApplyFragments([]string{"trufflehog", "filesystem", "--json", "--no-verification", "--no-update", "/tmp/staged"}, strat("filesystem", "--filter-entropy", "4.5"))
	if want := "trufflehog filesystem --json --no-verification --no-update /tmp/staged --filter-entropy 4.5"; strings.Join(got, " ") != want {
		t.Errorf("duplicate-bare argv %q, want %q", strings.Join(got, " "), want)
	}
	// Flow P0 guard clamps kr concurrency "-x 5" to ceiling 2.
	got = ApplyFragments([]string{"kr", "brute", "https://example.test", "-w", "routes.txt"}, strat("brute", "-x", "5"))
	if want := "kr brute https://example.test -w routes.txt -x 2"; strings.Join(got, " ") != want {
		t.Errorf("kiterunner brute argv %q, want %q", strings.Join(got, " "), want)
	}
	// (A `scan` fragment is NOT dropped by this rule — it is not
	// a duplicate — so the kiterunner `routes` dimension is
	// Picks-only in the profile instead; see Batch 5.)
	// C2 Batch 5 — non-duplicate bare words are kept: dig's MX,
	// +trace and @server are legitimate trailing positionals.
	got = ApplyFragments([]string{"dig", "+short", "example.test", "A", "example.test", "AAAA"}, strat("MX", "+trace", "@8.8.8.8"))
	if want := "dig +short example.test A example.test AAAA MX +trace @8.8.8.8"; strings.Join(got, " ") != want {
		t.Errorf("dig argv %q, want %q", strings.Join(got, " "), want)
	}
	// C2 Batch 5 — "-w <digits>" is a workload profile, not a
	// wordlist (hashcat "-w 1"): kept, not dropped by the
	// wordlist rule.
	got = ApplyFragments([]string{"hashcat", "-m", "0", "hash.txt", "rockyou.txt"}, strat("-w", "1", "-O"))
	if want := "hashcat -m 0 hash.txt rockyou.txt -w 1 -O"; strings.Join(got, " ") != want {
		t.Errorf("hashcat workload argv %q, want %q", strings.Join(got, " "), want)
	}
	// C2 Batch 5 — "--config <missing file>": the pair is
	// dropped (gitleaks-custom.toml is not bundled); an existing
	// file is kept, in both space and "=" forms.
	got = ApplyFragments([]string{"gitleaks", "detect", "--no-git", "--source", "/tmp/staged"}, strat("--config", filepath.Join(dir, "gitleaks-custom.toml")))
	if want := "gitleaks detect --no-git --source /tmp/staged"; strings.Join(got, " ") != want {
		t.Errorf("config-missing argv %q, want %q", strings.Join(got, " "), want)
	}
	cfg := filepath.Join(dir, "gitleaks-custom.toml")
	if err := os.WriteFile(cfg, []byte("title = \"x\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got = ApplyFragments([]string{"gitleaks", "detect", "--no-git", "--source", "/tmp/staged"}, strat("--config", cfg))
	if want := "gitleaks detect --no-git --source /tmp/staged --config " + cfg; strings.Join(got, " ") != want {
		t.Errorf("config-present argv %q, want %q", strings.Join(got, " "), want)
	}
	got = ApplyFragments([]string{"gitleaks", "detect", "--no-git", "--source", "/tmp/staged"}, strat("--config="+filepath.Join(dir, "nope.toml")))
	if want := "gitleaks detect --no-git --source /tmp/staged"; strings.Join(got, " ") != want {
		t.Errorf("config-equals-missing argv %q, want %q", strings.Join(got, " "), want)
	}
	// The input slices are not mutated.
	if len(base) != 5 || base[3] != "-silent" {
		t.Errorf("base argv mutated: %v", base)
	}
}

func TestEngineStore(t *testing.T) {
	// Nil engine: nil store. Engine with a fake (non-store)
	// history: nil store. Engine with a real store: that store.
	var nilEng *Engine
	if nilEng.Store() != nil {
		t.Errorf("nil engine Store() is not nil")
	}
	profs := mustProfiles(t)
	e := mustEngine(t, nil, allApprovals())
	if e.Store() != nil {
		t.Errorf("engine with nil history Store() is not nil")
	}
	dir := t.TempDir()
	st, err := store.Open(store.DefaultPath(dir))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	e2, err := NewEngine(profs, st, allApprovals(), "seed", 0)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if got := e2.Store(); got != st {
		t.Errorf("Store() returned %v, want the engine's store %v", got, st)
	}
	// Close() releases the store and nils it (idempotent).
	if err := e2.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if e2.Store() != nil {
		t.Errorf("Store() is not nil after Close()")
	}
	if err := e2.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

func TestSelectVariesAcrossSeeds(t *testing.T) {
	// The hooked runners rely on this: two run IDs select
	// different strategies for a fragment-bearing tool often
	// enough that the argv-delta test is meaningful (not a
	// guarantee per pair — the seed space is large; assert over
	// a batch of run IDs that at least two distinct variant sets
	// appear, and that fragments track the variants).
	e := mustEngine(t, nil, allApprovals())
	seen := map[string]bool{}
	fragSeen := map[string]bool{}
	for i := 0; i < 12; i++ {
		ctx := InvocationContext{Tool: "nikto", Phase: "hunt", Target: "example.test", TargetType: "unknown", RunID: "run-seed-" + string(rune('a'+i)), Index: 0}
		s, err := e.Select("nikto", ctx)
		if err != nil {
			t.Fatalf("Select nikto: %v", err)
		}
		seen[strings.Join(s.Variants, "+")] = true
		fragSeen[strings.Join(s.Fragments, " ")] = true
	}
	if len(seen) < 2 {
		t.Errorf("nikto selections do not vary across 12 run IDs: %v", seen)
	}
	if len(fragSeen) < 2 {
		t.Errorf("nikto fragments do not vary across 12 run IDs: %v", fragSeen)
	}
}
