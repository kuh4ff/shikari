package discovery

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/tools"
)

// neutraliseDNSEnv is the Batch 1 neutraliseCrawlTools twin for
// this batch: PATH/HOME/SHIKARI_TOOLS_DIR/SHIKARI_TOOLS_BUNDLED_DIR
// all point at empty temp dirs, so tools.Resolve finds nothing
// and no resolvers file or wordlist is visible. A test that wants
// a prerequisite present creates it in one of those temp dirs.
func neutraliseDNSEnv(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("PATH", t.TempDir())
	// Windows: os.UserHomeDir reads USERPROFILE, not HOME.
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("SHIKARI_TOOLS_DIR", t.TempDir())
	t.Setenv("SHIKARI_TOOLS_BUNDLED_DIR", t.TempDir())
	t.Setenv("SHIKARI_DNS_WORDLIST", "")
}

func TestParseSubjackJSON(t *testing.T) {
	data := []byte(`[{"subdomain":"dead.example.com","vulnerable":true,"service":"GitHub Pages","nonexist_domain":"deaduser.github.io"},` +
		`{"subdomain":"live.example.com","vulnerable":false,"service":"GitHub Pages"},` +
		`{"subdomain":"https://dead2.example.com/","vulnerable":true,"service":"Heroku"}]`)
	hits, err := ParseSubjackJSON(data)
	if err != nil {
		t.Fatalf("ParseSubjackJSON: %v", err)
	}
	if len(hits) != 2 {
		t.Fatalf("want 2 vulnerable hits, got %+v", hits)
	}
	if hits[0].Host != "dead.example.com" || hits[0].Service != "GitHub Pages" || hits[0].NonexistentDomain != "deaduser.github.io" {
		t.Fatalf("hit 0 = %+v, want dead.example.com/GitHub Pages/deaduser.github.io", hits[0])
	}
	if hits[1].Host != "dead2.example.com" || hits[1].Service != "Heroku" {
		t.Fatalf("hit 1 = %+v, want scheme-stripped dead2.example.com/Heroku", hits[1])
	}
}

func TestParseSubjackJSONL(t *testing.T) {
	data := []byte("{\"subdomain\":\"a.example.com\",\"vulnerable\":true,\"service\":\"S3\"}\n" +
		"{\"subdomain\":\"a.example.com\",\"vulnerable\":true,\"service\":\"S3\"}\n" +
		"{\"subdomain\":\"b.example.com\",\"vulnerable\":false}\n")
	hits, err := ParseSubjackJSON(data)
	if err != nil {
		t.Fatalf("ParseSubjackJSON JSONL: %v", err)
	}
	if len(hits) != 1 || hits[0].Host != "a.example.com" {
		t.Fatalf("want 1 deduped hit a.example.com, got %+v", hits)
	}
}

func TestParseSubjackJSONEmpty(t *testing.T) {
	hits, err := ParseSubjackJSON([]byte("[]"))
	if err != nil || len(hits) != 0 {
		t.Fatalf("empty array = %+v, %v, want 0 hits, nil error", hits, err)
	}
	hits, err = ParseSubjackJSON([]byte(""))
	if err != nil || len(hits) != 0 {
		t.Fatalf("empty input = %+v, %v, want 0 hits, nil error", hits, err)
	}
	if _, err := ParseSubjackJSON([]byte("{not json")); err == nil {
		t.Fatalf("want an error for garbage input, got nil")
	}
}

func TestParsePurednsLines(t *testing.T) {
	data := []byte("www.example.com\napi.example.com\nwww.example.com\n\nhttps://banner.example.com\nnot a host\n")
	got, err := ParsePurednsLines(data)
	if err != nil {
		t.Fatalf("ParsePurednsLines: %v", err)
	}
	want := []string{"www.example.com", "api.example.com"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestParseShufflednsJSONL(t *testing.T) {
	data := []byte("{\"host\":\"api.example.com\",\"ip\":[\"93.184.216.34\"]}\n" +
		"{\"subdomain\":\"www.example.com\"}\n" +
		"plain.example.com\n" +
		"{\"host\":\"api.example.com\"}\n")
	got, err := ParseShufflednsJSONL(data)
	if err != nil {
		t.Fatalf("ParseShufflednsJSONL: %v", err)
	}
	want := []string{"api.example.com", "www.example.com", "plain.example.com"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	if _, err := ParseShufflednsJSONL([]byte("{\"host\":}")); err == nil {
		t.Fatalf("want an error for a malformed JSON line, got nil")
	}
}

func TestSubdomainInScope(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{"*.example.com", "other.example.org"}, OutOfScope: []string{"bad.example.com"}}
	cases := []struct {
		host string
		want bool
	}{
		{"example.com", true},           // the target itself
		{"api.example.com", true},       // proper subdomain of the target
		{"a.b.example.com", true},       // deeper subdomain
		{"other.example.org", true},     // HostAllowed (listed in scope)
		{"bad.example.com", false},      // OutOfScope vetoes even a subdomain
		{"evil-example.com", false},     // shares a prefix, not a subdomain
		{"example.com.evil.com", false}, // target as a prefix, not a suffix
		{"other.com", false},            // unrelated
		{"", false},                     // empty
	}
	for _, c := range cases {
		if got := subdomainInScope(s, c.host); got != c.want {
			t.Errorf("subdomainInScope(%q) = %v, want %v", c.host, got, c.want)
		}
	}
	// HostAllowed alone would fail the subdomain cases: prove the
	// rule this helper exists for (exact-match drops subdomains).
	if (&core.Scope{Target: "example.com"}).HostAllowed("api.example.com") {
		t.Errorf("HostAllowed(api.example.com) unexpectedly true — the test premise is wrong")
	}
}

func TestFindResolversFileMissing(t *testing.T) {
	neutraliseDNSEnv(t)
	t.Chdir(t.TempDir())
	if p, reason := findResolversFile(); p != "" || !strings.Contains(reason, "no resolvers file found") {
		t.Fatalf("want missing-file reason, got path=%q reason=%q", p, reason)
	}
}

func TestFindResolversFileHome(t *testing.T) {
	neutraliseDNSEnv(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Chdir(t.TempDir())
	// Garbage file: exists but holds no resolver IPs.
	dir := filepath.Join(home, ".config", "puredns")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "resolvers.txt"), []byte("not-an-ip\nhello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if p, reason := findResolversFile(); p != "" || !strings.Contains(reason, "no parseable resolver IPs") {
		t.Fatalf("want garbage-file reason, got path=%q reason=%q", p, reason)
	}
	// Valid file: one IP line is enough.
	if err := os.WriteFile(filepath.Join(dir, "resolvers.txt"), []byte("# comment\n8.8.8.8\n1.1.1.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p, reason := findResolversFile()
	if reason != "" || !strings.HasSuffix(p, filepath.Join(".config", "puredns", "resolvers.txt")) {
		t.Fatalf("want the HOME resolvers file, got path=%q reason=%q", p, reason)
	}
}

func TestResolveShufflednsWordlist(t *testing.T) {
	neutraliseDNSEnv(t)
	if _, reason := ResolveShufflednsWordlist(""); !strings.Contains(reason, "no wordlist configured") {
		t.Fatalf("want no-wordlist reason, got %q", reason)
	}
	if _, reason := ResolveShufflednsWordlist("/nonexistent/wordlist.txt"); !strings.Contains(reason, "not found") {
		t.Fatalf("want missing-file reason for an explicit path, got %q", reason)
	}
	wl := filepath.Join(t.TempDir(), "subs.txt")
	if err := os.WriteFile(wl, []byte("www\napi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHIKARI_DNS_WORDLIST", wl)
	if got, reason := ResolveShufflednsWordlist(""); reason != "" || got != wl {
		t.Fatalf("want env wordlist %q, got %q reason %q", wl, got, reason)
	}
	if got, reason := ResolveShufflednsWordlist(wl); reason != "" || got != wl {
		t.Fatalf("want explicit wordlist %q, got %q reason %q", wl, got, reason)
	}
	t.Setenv("SHIKARI_DNS_WORDLIST", "/nonexistent/env-wordlist.txt")
	if _, reason := ResolveShufflednsWordlist(""); !strings.Contains(reason, "SHIKARI_DNS_WORDLIST") {
		t.Fatalf("want env-missing reason, got %q", reason)
	}
}

func TestPurednsProbeSet(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{"*.example.com"}}
	input := []string{"example.com", "api.example.com", "dead.example.com"}
	parsed := []string{"api.example.com", "unrelated.other.com", "example.com", "api.example.com"}
	probe, confirmed, pruned := purednsProbeSet(s, input, parsed)
	if probe == nil {
		t.Fatalf("want a probe set, got nil")
	}
	if !probe["example.com"] || !probe["api.example.com"] || probe["dead.example.com"] {
		t.Fatalf("probe set = %v, want {example.com, api.example.com}", probe)
	}
	if len(confirmed) != 2 || len(pruned) != 1 || pruned[0] != "dead.example.com" {
		t.Fatalf("confirmed=%v pruned=%v, want confirmed 2 / pruned [dead.example.com]", confirmed, pruned)
	}
	// 0 confirmations: nil probe (caller probes the full set),
	// everything pruned.
	probe, confirmed, pruned = purednsProbeSet(s, input, []string{"unrelated.other.com"})
	if probe != nil || len(confirmed) != 0 || len(pruned) != 3 {
		t.Fatalf("0-confirmation: probe=%v confirmed=%v pruned=%v, want nil/0/3", probe, confirmed, pruned)
	}
	// The target is never pruned from the probe set even when
	// puredns fails to confirm it.
	probe, confirmed, _ = purednsProbeSet(s, input, []string{"api.example.com"})
	if probe == nil || !probe["example.com"] {
		t.Fatalf("probe set must always hold the target, got %v", probe)
	}
	if len(confirmed) != 1 {
		t.Fatalf("confirmed=%v, want [api.example.com]", confirmed)
	}
}

func TestMergeShufflednsNames(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{"*.example.com"}}
	names := map[string]bool{"example.com": true, "api.example.com": true}
	found := []string{"www.example.com", "api.example.com", "evil.com", "mail.example.com"}
	added, stored, capped := mergeShufflednsNames(s, names, found)
	if added != 2 || capped {
		t.Fatalf("added=%d capped=%v, want 2/false", added, capped)
	}
	if !names["www.example.com"] || !names["mail.example.com"] || names["evil.com"] {
		t.Fatalf("names = %v, want www+mail added, evil.com excluded", names)
	}
	if len(stored) != 2 {
		t.Fatalf("stored = %v, want the 2 added names", stored)
	}
}

func TestMergeShufflednsNamesCap(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{"*.example.com"}}
	names := map[string]bool{"example.com": true}
	var found []string
	for i := 0; i < maxShufflednsNew+50; i++ {
		found = append(found, fmt.Sprintf("w%d.example.com", i))
	}
	added, _, capped := mergeShufflednsNames(s, names, found)
	if added != maxShufflednsNew || !capped {
		t.Fatalf("added=%d capped=%v, want %d/true", added, capped, maxShufflednsNew)
	}
	if len(names) != maxShufflednsNew+1 {
		t.Fatalf("names size = %d, want %d", len(names), maxShufflednsNew+1)
	}
}

func TestCapSubjackHits(t *testing.T) {
	var hits []SubjackHit
	for i := 0; i < maxSubjackHits+25; i++ {
		hits = append(hits, SubjackHit{Host: fmt.Sprintf("h%d.example.com", i), Service: "S3"})
	}
	capped, hit := capSubjackHits(hits)
	if len(capped) != maxSubjackHits || !hit {
		t.Fatalf("capped=%d hit=%v, want %d/true", len(capped), hit, maxSubjackHits)
	}
	kept, hit := capSubjackHits(hits[:3])
	if len(kept) != 3 || hit {
		t.Fatalf("small list capped=%d hit=%v, want 3/false", len(kept), hit)
	}
}

func TestSubjackCandidates(t *testing.T) {
	hits := []SubjackHit{
		{Host: "dead.example.com", Service: "GitHub Pages", NonexistentDomain: "deaduser.github.io"},
		{Host: "old.example.com", Service: "Heroku"},
	}
	cands := SubjackCandidates(hits, 2)
	if len(cands) != 2 {
		t.Fatalf("want 2 candidates, got %d", len(cands))
	}
	c := cands[0]
	if c.ID != "EV-SUBJACK-003" || c.Module != "tools_subjack" || c.Severity != "Low" || c.Confidence != "Medium" {
		t.Fatalf("candidate 0 = %+v, want EV-SUBJACK-003/tools_subjack/Low/Medium", c)
	}
	if c.OWASP != "A01" || c.CWE != "CWE-284" || c.URL != "https://dead.example.com" {
		t.Fatalf("candidate 0 = %+v, want A01/CWE-284/https://dead.example.com", c)
	}
	if !strings.Contains(c.Title, "(candidate)") || !strings.Contains(c.Proof, "candidate") ||
		!strings.Contains(c.Proof, "GitHub Pages") || !strings.Contains(c.Proof, "deaduser.github.io") {
		t.Fatalf("candidate 0 title/proof = %q / %q, want (candidate) + service + nonexist domain", c.Title, c.Proof)
	}
	if !core.IsLabelledCandidate(c) {
		t.Fatalf("candidate 0 must be labelled a candidate by IsLabelledCandidate")
	}
	if cands[1].ID != "EV-SUBJACK-004" {
		t.Fatalf("candidate 1 ID = %q, want EV-SUBJACK-004", cands[1].ID)
	}
}

func TestLoadSubjackHits(t *testing.T) {
	runDir := t.TempDir()
	if _, err := LoadSubjackHits(runDir); err == nil {
		t.Fatalf("want an error for a missing subjack.json, got nil")
	}
	outDir := filepath.Join(runDir, "discovery")
	sum := SubjackSummary{Tool: "subjack", Found: true, Ran: true, Note: "ran OK", Generated: dnsGenerated(),
		Checked: 2, Hits: []SubjackHit{{Host: "dead.example.com", Service: "S3"}}}
	if err := WriteJSON(outDir, "subjack.json", sum); err != nil {
		t.Fatal(err)
	}
	hits, err := LoadSubjackHits(runDir)
	if err != nil {
		t.Fatalf("LoadSubjackHits: %v", err)
	}
	if len(hits) != 1 || hits[0].Host != "dead.example.com" || hits[0].Service != "S3" {
		t.Fatalf("hits = %+v, want [dead.example.com/S3]", hits)
	}
	// Corrupt file: an error, never an empty hit list that reads
	// as a clean check.
	if err := os.WriteFile(filepath.Join(outDir, "subjack.json"), []byte("{nope"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSubjackHits(runDir); err == nil {
		t.Fatalf("want an error for a corrupt subjack.json, got nil")
	}
}

func TestRunSubjackMissing(t *testing.T) {
	neutraliseDNSEnv(t)
	outDir := t.TempDir()
	s := &core.Scope{Target: "example.com", InScope: []string{"*.example.com"}}
	results := []SubdomainResult{{Name: "example.com", Live: true}, {Name: "api.example.com", Live: true}}
	hits, st := RunSubjack(s, core.NewBus(), results, outDir)
	if hits != nil || st.Found || st.Ran {
		t.Fatalf("want missing-tool status, got hits=%v st=%+v", hits, st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "subjack.json"))
	if err != nil {
		t.Fatalf("subjack.json not written: %v", err)
	}
	var sum SubjackSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("subjack.json is not valid JSON: %v", err)
	}
	if sum.Tool != "subjack" || sum.Found || sum.Ran || sum.Generated == "" {
		t.Fatalf("want missing-tool summary, got %+v", sum)
	}
}

func TestRunSubjackNoInput(t *testing.T) {
	neutraliseDNSEnv(t)
	outDir := t.TempDir()
	s := &core.Scope{Target: "example.com", InScope: []string{"*.example.com"}}
	// Empty results AND out-of-scope-only results both skip with
	// the no-input reason — and the more specific reason wins over
	// "not installed" (Batch 3 check order).
	for _, results := range [][]SubdomainResult{
		{},
		{{Name: "evil.com", Live: true}, {Name: "example.com.evil.com", Live: true}},
	} {
		hits, st := RunSubjack(s, core.NewBus(), results, outDir)
		if hits != nil || st.Ran || !strings.Contains(st.Note, "no in-scope subdomains") {
			t.Fatalf("want no-input skip, got hits=%v st=%+v", hits, st)
		}
	}
}

func TestRunSubjackIPTarget(t *testing.T) {
	neutraliseDNSEnv(t)
	hits, st := RunSubjack(&core.Scope{Target: "127.0.0.1"}, core.NewBus(),
		[]SubdomainResult{{Name: "127.0.0.1", Live: true}}, t.TempDir())
	if hits != nil || st.Ran || !strings.Contains(st.Note, "IP target") {
		t.Fatalf("want IP-target skip, got hits=%v st=%+v", hits, st)
	}
}

func TestRunPurednsMissingMassdns(t *testing.T) {
	neutraliseDNSEnv(t)
	outDir := t.TempDir()
	s := &core.Scope{Target: "example.com", InScope: []string{"*.example.com"}}
	names := map[string]bool{"example.com": true, "api.example.com": true}
	probe, st := RunPuredns(s, outDir, names)
	if probe != nil || st.Ran || !strings.Contains(st.Note, "massdns not found") {
		t.Fatalf("want massdns-missing skip, got probe=%v st=%+v", probe, st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "puredns.json"))
	if err != nil {
		t.Fatalf("puredns.json not written: %v", err)
	}
	var sum PurednsSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("puredns.json is not valid JSON: %v", err)
	}
	if sum.Ran || sum.Generated == "" {
		t.Fatalf("want not-run summary, got %+v", sum)
	}
}

func TestRunPurednsIPTarget(t *testing.T) {
	neutraliseDNSEnv(t)
	probe, st := RunPuredns(&core.Scope{Target: "127.0.0.1"}, t.TempDir(), map[string]bool{"127.0.0.1": true})
	if probe != nil || st.Ran || !strings.Contains(st.Note, "IP target") {
		t.Fatalf("want IP-target skip, got probe=%v st=%+v", probe, st)
	}
}

func TestRunShufflednsNoWordlist(t *testing.T) {
	neutraliseDNSEnv(t)
	outDir := t.TempDir()
	s := &core.Scope{Target: "example.com", InScope: []string{"*.example.com"}}
	names := map[string]bool{"example.com": true}
	st := RunShuffledns(s, outDir, names)
	if st.Ran || !strings.Contains(st.Note, "no wordlist configured") {
		t.Fatalf("want no-wordlist skip, got %+v", st)
	}
	if len(names) != 1 {
		t.Fatalf("a skipped shuffledns must not touch the enum map, got %v", names)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "shuffledns.json"))
	if err != nil {
		t.Fatalf("shuffledns.json not written: %v", err)
	}
	var sum ShufflednsSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("shuffledns.json is not valid JSON: %v", err)
	}
	if sum.Ran || sum.Generated == "" {
		t.Fatalf("want not-run summary, got %+v", sum)
	}
}

func TestRunShufflednsWordlistThenMassdns(t *testing.T) {
	neutraliseDNSEnv(t)
	// Wordlist present, massdns absent: the reason must name
	// massdns (check order: wordlist first, then massdns).
	wl := filepath.Join(t.TempDir(), "subs.txt")
	if err := os.WriteFile(wl, []byte("www\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHIKARI_DNS_WORDLIST", wl)
	st := RunShuffledns(&core.Scope{Target: "example.com"}, t.TempDir(), map[string]bool{"example.com": true})
	if st.Ran || !strings.Contains(st.Note, "massdns not found") {
		t.Fatalf("want massdns-missing skip, got %+v", st)
	}
}

func TestRunShufflednsIPTarget(t *testing.T) {
	neutraliseDNSEnv(t)
	st := RunShuffledns(&core.Scope{Target: "127.0.0.1"}, t.TempDir(), map[string]bool{"127.0.0.1": true})
	if st.Ran || !strings.Contains(st.Note, "IP target") {
		t.Fatalf("want IP-target skip, got %+v", st)
	}
}

// The three live tests below SKIP on the VM (subjack is not
// installed here; puredns/shuffledns ARE present in
// shikari-mod/bin but massdns is not resolvable by tools.Resolve
// and no resolvers file exists — both prerequisites fail). They
// must RUN on the laptop, where the binaries + massdns live.
// They use real public DNS names (example.com) and real public
// resolvers, so they need network DNS on the laptop; a failure
// there is a real integration failure, not a flaky-test excuse.

// TestRunSubjackLiveLocal runs the real subjack against a small
// in-scope list. example.com / www.example.com have no CNAME to
// a provider, so 0 hits is expected — but the test asserts only
// what the run itself guarantees (Ran, Checked counts the
// in-scope hosts only, every hit is in scope), so a future
// fingerprint change cannot fail it spuriously. The
// out-of-scope row (evil.example.org) must never reach the
// binary: Checked counts it out.
func TestRunSubjackLiveLocal(t *testing.T) {
	if _, _, ok := tools.Resolve("subjack"); !ok {
		t.Skip("subjack not installed")
	}
	outDir := t.TempDir()
	s := &core.Scope{Target: "example.com", InScope: []string{"*.example.com"}}
	results := []SubdomainResult{
		{Name: "example.com", Live: true},
		{Name: "www.example.com", Live: true},
		{Name: "evil.example.org", Live: true},
	}
	hits, st := RunSubjack(s, core.NewBus(), results, outDir)
	if !st.Ran {
		t.Fatalf("subjack did not run: %+v", st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "subjack.json"))
	if err != nil {
		t.Fatalf("subjack.json not written: %v", err)
	}
	var sum SubjackSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("subjack.json is not valid JSON: %v", err)
	}
	if sum.Checked != 2 {
		t.Fatalf("Checked = %d, want 2 (example.com + www.example.com; evil.example.org is out of scope)", sum.Checked)
	}
	for _, h := range hits {
		if !subdomainInScope(s, h.Host) {
			t.Fatalf("hit for out-of-scope host %q escaped the filter: %+v", h.Host, hits)
		}
	}
}

// TestRunPurednsLiveLocal runs the real puredns against three
// names with a temp HOME resolvers file (8.8.8.8, 1.1.1.1).
// example.com must confirm; the nx name must not.
func TestRunPurednsLiveLocal(t *testing.T) {
	if _, _, ok := tools.Resolve("puredns"); !ok {
		t.Skip("puredns not installed")
	}
	if _, _, ok := tools.Resolve("massdns"); !ok {
		t.Skip("massdns not installed — puredns cannot run without it")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Chdir(t.TempDir())
	dir := filepath.Join(home, ".config", "puredns")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "resolvers.txt"), []byte("8.8.8.8\n1.1.1.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := t.TempDir()
	s := &core.Scope{Target: "example.com", InScope: []string{"*.example.com"}}
	names := map[string]bool{
		"example.com": true, "www.example.com": true,
		"nonexistent-xyz-12345.example.com": true,
	}
	probe, st := RunPuredns(s, outDir, names)
	if !st.Ran {
		t.Fatalf("puredns did not run: %+v", st)
	}
	if probe == nil {
		t.Fatalf("want a probe set, got nil (status %+v)", st)
	}
	if !probe["example.com"] {
		t.Fatalf("probe set = %v, want example.com confirmed", probe)
	}
	if probe["nonexistent-xyz-12345.example.com"] {
		t.Fatalf("probe set = %v, the nx name must be pruned", probe)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "puredns.json"))
	if err != nil {
		t.Fatalf("puredns.json not written: %v", err)
	}
	var sum PurednsSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("puredns.json is not valid JSON: %v", err)
	}
	if sum.Input != 3 || len(sum.Confirmed) == 0 {
		t.Fatalf("puredns summary = %+v, want Input 3 and ≥1 confirmed", sum)
	}
}

// TestRunShufflednsLiveLocal runs the real shuffledns
// brute-force against example.com with a 2-word wordlist.
// www.example.com must be found; the nx word must not.
func TestRunShufflednsLiveLocal(t *testing.T) {
	if _, _, ok := tools.Resolve("shuffledns"); !ok {
		t.Skip("shuffledns not installed")
	}
	if _, _, ok := tools.Resolve("massdns"); !ok {
		t.Skip("massdns not installed — shuffledns cannot run without it")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Chdir(t.TempDir())
	dir := filepath.Join(home, ".config", "puredns")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "resolvers.txt"), []byte("8.8.8.8\n1.1.1.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	wl := filepath.Join(t.TempDir(), "subs.txt")
	if err := os.WriteFile(wl, []byte("www\nnonexistent-xyz-12345\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHIKARI_DNS_WORDLIST", wl)
	outDir := t.TempDir()
	s := &core.Scope{Target: "example.com", InScope: []string{"*.example.com"}}
	names := map[string]bool{"example.com": true}
	st := RunShuffledns(s, outDir, names)
	if !st.Ran {
		t.Fatalf("shuffledns did not run: %+v", st)
	}
	if !names["www.example.com"] {
		t.Fatalf("names = %v, want www.example.com brute-forced", names)
	}
	if names["nonexistent-xyz-12345.example.com"] {
		t.Fatalf("names = %v, the nx word must not resolve", names)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "shuffledns.json"))
	if err != nil {
		t.Fatalf("shuffledns.json not written: %v", err)
	}
	var sum ShufflednsSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("shuffledns.json is not valid JSON: %v", err)
	}
	if sum.Added < 1 {
		t.Fatalf("shuffledns summary = %+v, want Added ≥ 1", sum)
	}
}
