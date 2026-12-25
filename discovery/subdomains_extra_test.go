package discovery

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"shikari/core"
)

// skipIfToolPresent skips a missing-binary test when the binary
// IS resolvable on this machine: the missing branch is then
// unobservable here (and the parse/merge logic is covered by
// the unit tests below). On the laptop all 11 Batch 1 binaries
// are absent, so these tests RUN there.
func skipIfToolPresent(t *testing.T, tool string) {
	t.Helper()
	if _, ok := ResolveToolPath(tool); ok {
		t.Skipf("%s is installed on this machine — missing-binary branch unobservable here", tool)
	}
}

func TestMergeEnumNames(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com"}}
	names := map[string]bool{"example.com": true}
	added, stored, capped, dropped := mergeEnumNames(s, names, []string{
		"api.example.com",
		"api.example.com",  // exact dup
		"evil-example.com", // suffix lookalike — NOT a subdomain
		"example.com.evil.com",
		"other.org",
		"dev.example.com",
	})
	if added != 2 {
		t.Fatalf("added = %d, want 2 (api + dev)", added)
	}
	if capped {
		t.Fatalf("capped = true, want false")
	}
	if dropped != 3 {
		t.Fatalf("dropped = %d, want 3 (evil-example, example.com.evil.com, other.org)", dropped)
	}
	if len(stored) != 2 || stored[0] != "api.example.com" || stored[1] != "dev.example.com" {
		t.Fatalf("stored = %v, want [api.example.com dev.example.com]", stored)
	}
	if !names["api.example.com"] || !names["dev.example.com"] {
		t.Fatalf("names map missing merged names: %v", names)
	}
	if names["evil-example.com"] || names["other.org"] {
		t.Fatalf("out-of-scope names entered the map: %v", names)
	}
}

// The merge is case-sensitive on input (runners lowercase
// their parse output first); a mixed-case duplicate that
// survives parsing must not double-count. ParsePurednsLines
// lowercases, so assert the merge of its output is exact.
func TestMergeEnumNamesFromParsedLines(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com"}}
	names := map[string]bool{"example.com": true}
	parsed, err := ParsePurednsLines([]byte("API.EXAMPLE.COM\napi.example.com\nWWW.EXAMPLE.COM\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed) != 2 {
		t.Fatalf("parsed = %v, want 2 deduped lowercase names", parsed)
	}
	added, _, _, _ := mergeEnumNames(s, names, parsed)
	if added != 2 {
		t.Fatalf("added = %d, want 2", added)
	}
}

func TestMergeEnumNamesCap(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com"}}
	names := map[string]bool{"example.com": true}
	var found []string
	for i := 0; i < maxBatch1New+50; i++ {
		found = append(found, "h"+strconv.Itoa(i)+".example.com")
	}
	added, stored, capped, dropped := mergeEnumNames(s, names, found)
	if added != maxBatch1New {
		t.Fatalf("added = %d, want %d", added, maxBatch1New)
	}
	if !capped {
		t.Fatalf("capped = false, want true")
	}
	if dropped != 0 {
		t.Fatalf("dropped = %d, want 0", dropped)
	}
	if len(stored) != maxBatch1Stored {
		t.Fatalf("stored = %d, want %d", len(stored), maxBatch1Stored)
	}
	if len(names) != maxBatch1New+1 {
		t.Fatalf("names map = %d, want %d", len(names), maxBatch1New+1)
	}
}

func TestParseSdlookupJSON(t *testing.T) {
	// JSONL objects (one internetdb response per line).
	got, err := ParseSdlookupJSON([]byte(
		`{"ip":"93.184.216.34","ports":[80,443],"hostnames":["example.com","www.example.com"]}` + "\n" +
			`{"ip":"93.184.216.35","hostnames":["api.example.com"],"cpes":["cpe:/a:nginx:nginx"]}` + "\n" +
			`not json at all` + "\n" +
			`{"ip":"93.184.216.36","hostname":"solo.example.com"}` + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"api.example.com", "example.com", "solo.example.com", "www.example.com"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d] = %q, want %q (full: %v)", i, got[i], want[i], got)
		}
	}
	// JSON array form.
	got, err = ParseSdlookupJSON([]byte(
		`[{"ip":"1.2.3.4","hostnames":["a.example.com","A.EXAMPLE.COM","b.example.com"]}]`))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "a.example.com" || got[1] != "b.example.com" {
		t.Fatalf("array form got %v, want [a.example.com b.example.com]", got)
	}
	// Empty + junk-only.
	got, err = ParseSdlookupJSON([]byte(""))
	if err != nil || len(got) != 0 {
		t.Fatalf("empty: got %v err %v", got, err)
	}
	got, err = ParseSdlookupJSON([]byte("banner line\n"))
	if err != nil || len(got) != 0 {
		t.Fatalf("junk-only: got %v err %v", got, err)
	}
}

func TestSdlookupIPs(t *testing.T) {
	records := []DNSRecord{
		{Host: "a.example.com", A: []string{"93.184.216.34", "93.184.216.34"}, AAAA: []string{"2606:2800:220:1:248:1893:25c8:1946"}},
		{Host: "b.example.com", A: []string{"not-an-ip", "93.184.216.35"}},
		{Host: "c.example.com"},
	}
	got := sdlookupIPs(records)
	want := []string{"2606:2800:220:1:248:1893:25c8:1946", "93.184.216.34", "93.184.216.35"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d] = %q, want %q", i, got[i], want[i])
		}
	}
	// Private/loopback answers never reach internetdb (batch07).
	if got := sdlookupIPs([]DNSRecord{{Host: "h.example.com", A: []string{"10.0.0.1", "127.0.0.1", "192.168.1.1"}}}); len(got) != 0 {
		t.Fatalf("private IPs leaked to sdlookup: %v", got)
	}
	// Cap: 250 distinct public IPs in, maxSdlookupIPs out.
	var many []DNSRecord
	for i := 0; i < 250; i++ {
		many = append(many, DNSRecord{Host: "h.example.com", A: []string{"93.184." + strconv.Itoa(i/250) + "." + strconv.Itoa(i%250)}})
	}
	if got := sdlookupIPs(many); len(got) != maxSdlookupIPs {
		t.Fatalf("capped IPs = %d, want %d", len(got), maxSdlookupIPs)
	}
}

func TestParseNextr4yJSON(t *testing.T) {
	data := []byte(`{
		"BaseURL": "https://example.com",
		"IsNextJS": true,
		"DetectionStatus": "detected",
		"ScanStatus": "complete",
		"DetectedNextVersion": "15.5.15",
		"DetectedReactVersion": "19.0.0",
		"BuildID": "abc123",
		"Router": "mixed",
		"Routes": {"/sign-in": ["https://example.com/_next/static/chunks/pages/sign-in-abc.js"], "/": ["https://example.com/_next/static/chunks/pages/index.js"]},
		"DiscoveredURLs": ["https://example.com", "https://example.com/sign-in"],
		"ExecutionError": null
	}`)
	res, err := ParseNextr4yJSON(data)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsNextJS == nil || !*res.IsNextJS {
		t.Fatalf("IsNextJS = %v, want true", res.IsNextJS)
	}
	if res.NextVersion != "15.5.15" || res.BuildID != "abc123" || res.Router != "mixed" {
		t.Fatalf("fingerprint fields wrong: %+v", res)
	}
	routes := nextr4yRoutes(res)
	if len(routes) != 2 || routes[0] != "/" || routes[1] != "/sign-in" {
		t.Fatalf("routes = %v, want [/ /sign-in]", routes)
	}
	if len(res.DiscoveredURLs) != 2 {
		t.Fatalf("DiscoveredURLs = %d, want 2", len(res.DiscoveredURLs))
	}
	// Null IsNextJS (evidence unavailable) parses, not errors.
	res, err = ParseNextr4yJSON([]byte(`{"BaseURL":"https://example.com","IsNextJS":null,"ScanStatus":"complete"}`))
	if err != nil {
		t.Fatal(err)
	}
	if res.IsNextJS != nil {
		t.Fatalf("IsNextJS = %v, want nil", res.IsNextJS)
	}
	// Empty / non-JSON is an error, never a silent "not Next.js".
	if _, err := ParseNextr4yJSON([]byte("")); err == nil {
		t.Fatalf("empty output: want error")
	}
	if _, err := ParseNextr4yJSON([]byte("not json")); err == nil {
		t.Fatalf("non-JSON output: want error")
	}
}

func TestRunSigsubsMissing(t *testing.T) {
	skipIfToolPresent(t, "sigsubs")
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com"}}
	outDir := t.TempDir()
	st := RunSigsubs(s, outDir, map[string]bool{"example.com": true})
	if st.Found || st.Ran {
		t.Fatalf("missing sigsubs: %+v, want Found=false Ran=false", st)
	}
	if _, err := os.Stat(filepath.Join(outDir, "sigsubs.json")); err != nil {
		t.Fatalf("sigsubs.json not written: %v", err)
	}
}

func TestRunSubEXMissing(t *testing.T) {
	skipIfToolPresent(t, "subEX")
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com"}}
	outDir := t.TempDir()
	st := RunSubEX(s, outDir, map[string]bool{"example.com": true})
	if st.Found || st.Ran {
		t.Fatalf("missing subEX: %+v, want Found=false Ran=false", st)
	}
	if _, err := os.Stat(filepath.Join(outDir, "subEX.json")); err != nil {
		t.Fatalf("subEX.json not written: %v", err)
	}
}

func TestRunAlterxMissing(t *testing.T) {
	skipIfToolPresent(t, "alterx")
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com"}}
	outDir := t.TempDir()
	names := map[string]bool{"example.com": true, "api.example.com": true}
	st := RunAlterx(s, outDir, names)
	if st.Found || st.Ran {
		t.Fatalf("missing alterx: %+v, want Found=false Ran=false", st)
	}
	if len(names) != 2 {
		t.Fatalf("missing alterx mutated the map: %v", names)
	}
	if _, err := os.Stat(filepath.Join(outDir, "alterx.json")); err != nil {
		t.Fatalf("alterx.json not written: %v", err)
	}
}

func TestRunGotatorMissing(t *testing.T) {
	skipIfToolPresent(t, "gotator")
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com"}}
	outDir := t.TempDir()
	names := map[string]bool{"example.com": true, "api.example.com": true}
	st := RunGotator(s, outDir, names)
	if st.Found || st.Ran {
		t.Fatalf("missing gotator: %+v, want Found=false Ran=false", st)
	}
	if len(names) != 2 {
		t.Fatalf("missing gotator mutated the map: %v", names)
	}
	if _, err := os.Stat(filepath.Join(outDir, "gotator.json")); err != nil {
		t.Fatalf("gotator.json not written: %v", err)
	}
}

func TestRunSdlookupMissing(t *testing.T) {
	skipIfToolPresent(t, "sdlookup")
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com"}}
	outDir := t.TempDir()
	records := []DNSRecord{{Host: "example.com", A: []string{"93.184.216.34"}}}
	st := RunSdlookup(s, outDir, map[string]bool{"example.com": true}, records)
	if st.Found || st.Ran {
		t.Fatalf("missing sdlookup: %+v, want Found=false Ran=false", st)
	}
	if _, err := os.Stat(filepath.Join(outDir, "sdlookup.json")); err != nil {
		t.Fatalf("sdlookup.json not written: %v", err)
	}
}

func TestRunSdlookupNoIPs(t *testing.T) {
	// dnsx confirmed nothing: skip with the specific reason,
	// before any binary check.
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com"}}
	st := RunSdlookup(s, t.TempDir(), map[string]bool{"example.com": true}, nil)
	if st.Ran || !strings.Contains(st.Note, "no resolved IPs") {
		t.Fatalf("no-IP sdlookup: %+v, want not-run with the no-IP reason", st)
	}
}

func TestRunNextr4yMissing(t *testing.T) {
	skipIfToolPresent(t, "nextr4y")
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com"}}
	outDir := t.TempDir()
	st := RunNextr4y(s, &core.Bus{}, outDir, nil, nil)
	if st.Found || st.Ran {
		t.Fatalf("missing nextr4y: %+v, want Found=false Ran=false", st)
	}
	if _, err := os.Stat(filepath.Join(outDir, "nextr4y.json")); err != nil {
		t.Fatalf("nextr4y.json not written: %v", err)
	}
}

func TestBatch1IPTargets(t *testing.T) {
	s := &core.Scope{Target: "127.0.0.1"}
	outDir := t.TempDir()
	names := map[string]bool{"127.0.0.1": true}
	runners := []struct {
		name string
		run  func() ToolStatus
	}{
		{"sigsubs", func() ToolStatus { return RunSigsubs(s, outDir, names) }},
		{"subEX", func() ToolStatus { return RunSubEX(s, outDir, names) }},
		{"alterx", func() ToolStatus { return RunAlterx(s, outDir, names) }},
		{"gotator", func() ToolStatus { return RunGotator(s, outDir, names) }},
		{"sdlookup", func() ToolStatus {
			return RunSdlookup(s, outDir, names, []DNSRecord{{Host: "127.0.0.1", A: []string{"127.0.0.1"}}})
		}},
	}
	for _, r := range runners {
		want := "IP target"
		if st := r.run(); st.Ran || !strings.Contains(st.Note, want) {
			t.Fatalf("%s on IP target: %+v, want not-run with the IP reason", r.name, st)
		}
	}
	if len(names) != 1 {
		t.Fatalf("IP-target runs mutated the map: %v", names)
	}
	// nextr4y is the exception: it scans a SITE, not
	// subdomains, so an IP target is a valid scan target and
	// the skip (on this machine) must be the missing binary,
	// not an IP complaint.
	skipIfToolPresent(t, "nextr4y")
	if st := RunNextr4y(s, &core.Bus{}, outDir, nil, nil); st.Ran || strings.Contains(st.Note, "IP target") {
		t.Fatalf("nextr4y on IP target: %+v, want missing-binary skip, not an IP skip", st)
	}
}

func TestRunExtraSources(t *testing.T) {
	// The EnumSource plumbing, tested WITHOUT the full chain:
	// RunSubdomains itself executes real binaries whenever
	// they resolve (bundled bin/, ~/workspace/bin, PATH — on
	// this VM httpx resolves from ~/workspace/bin and probes
	// the network, so a RunSubdomains-level test hung 350 s
	// in a real httpx child). runExtraSources is the new
	// code; the chain is pre-existing and its end-to-end
	// proof is a real `shikari discover` run on the laptop
	// (see REPORT.md).
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com"}}
	names := map[string]bool{"example.com": true}
	fake := func(s *core.Scope, outDir string) ([]string, ToolStatus) {
		return []string{"api.example.com", "evil-example.com", "other.org"},
			ToolStatus{Tool: "fake-enum", Found: true, Ran: true, Note: "fake ran OK"}
	}
	// A source that did NOT run must not merge its names.
	skipped := func(s *core.Scope, outDir string) ([]string, ToolStatus) {
		return []string{"skipped.example.com"},
			ToolStatus{Tool: "fake-skipped", Found: false, Ran: false, Note: "no key"}
	}
	statuses := runExtraSources(s, t.TempDir(), names, fake, skipped)
	if len(statuses) != 2 {
		t.Fatalf("statuses = %d, want 2", len(statuses))
	}
	if statuses[0].Tool != "fake-enum" || !statuses[0].Ran {
		t.Fatalf("fake-enum status wrong: %+v", statuses[0])
	}
	if statuses[1].Tool != "fake-skipped" || statuses[1].Ran {
		t.Fatalf("fake-skipped status wrong: %+v", statuses[1])
	}
	if !names["api.example.com"] {
		t.Fatalf("fake-enum name api.example.com missing from %v", names)
	}
	if names["evil-example.com"] || names["other.org"] || names["skipped.example.com"] {
		t.Fatalf("out-of-scope or skipped names entered the map: %v", names)
	}
	if !names["example.com"] {
		t.Fatalf("seed target missing from %v", names)
	}
}

// --- LiveLocal: run the REAL binary when installed, skip
// otherwise. On the VM and on the laptop (all 11 missing)
// these all skip today; they RUN on the laptop once the
// tool is installed (shikari tools install <tool>), which
// is the end-to-end proof for each runner's argv + parse +
// merge. A live run asserts the binary EXECUTED (Ran —
// runTool sets Ran even on a non-zero exit, so a dead
// remote API or a blocked scrape is a run error in the
// note, not a test failure) and that the summary was
// written; it never asserts a name count (passive sources
// legitimately return 0 for a fresh target).

func liveLocal(t *testing.T, tool string) {
	t.Helper()
	if _, ok := ResolveToolPath(tool); !ok {
		t.Skipf("%s not installed — live test needs the real binary", tool)
	}
}

func TestRunSigsubsLiveLocal(t *testing.T) {
	liveLocal(t, "sigsubs")
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com"}}
	outDir := t.TempDir()
	names := map[string]bool{"example.com": true}
	st := RunSigsubs(s, outDir, names)
	if !st.Ran {
		t.Fatalf("sigsubs live: not run: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(outDir, "sigsubs.json")); err != nil {
		t.Fatalf("sigsubs.json not written: %v", err)
	}
}

func TestRunSubEXLiveLocal(t *testing.T) {
	liveLocal(t, "subEX")
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com"}}
	outDir := t.TempDir()
	names := map[string]bool{"example.com": true}
	st := RunSubEX(s, outDir, names)
	if !st.Ran {
		t.Fatalf("subEX live: not run: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(outDir, "subEX.json")); err != nil {
		t.Fatalf("subEX.json not written: %v", err)
	}
}

func TestRunAlterxLiveLocal(t *testing.T) {
	liveLocal(t, "alterx")
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com"}}
	outDir := t.TempDir()
	names := map[string]bool{"example.com": true, "api.example.com": true}
	st := RunAlterx(s, outDir, names)
	if !st.Ran {
		t.Fatalf("alterx live: not run: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(outDir, "alterx.json")); err != nil {
		t.Fatalf("alterx.json not written: %v", err)
	}
}

func TestRunGotatorLiveLocal(t *testing.T) {
	liveLocal(t, "gotator")
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com"}}
	outDir := t.TempDir()
	names := map[string]bool{"example.com": true, "api.example.com": true}
	st := RunGotator(s, outDir, names)
	if !st.Ran {
		t.Fatalf("gotator live: not run: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(outDir, "gotator.json")); err != nil {
		t.Fatalf("gotator.json not written: %v", err)
	}
}

func TestRunSdlookupLiveLocal(t *testing.T) {
	liveLocal(t, "sdlookup")
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com"}}
	outDir := t.TempDir()
	names := map[string]bool{"example.com": true}
	records := []DNSRecord{{Host: "example.com", A: []string{"93.184.216.34"}}}
	st := RunSdlookup(s, outDir, names, records)
	if !st.Ran {
		t.Fatalf("sdlookup live: not run: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(outDir, "sdlookup.json")); err != nil {
		t.Fatalf("sdlookup.json not written: %v", err)
	}
}

func TestRunNextr4yLiveLocal(t *testing.T) {
	liveLocal(t, "nextr4y")
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com"}}
	outDir := t.TempDir()
	st := RunNextr4y(s, &core.Bus{}, outDir, nil, nil)
	if !st.Ran {
		t.Fatalf("nextr4y live: not run: %+v", st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "nextr4y.json"))
	if err != nil {
		t.Fatalf("nextr4y.json not written: %v", err)
	}
	var sum Nextr4ySummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("nextr4y.json is not valid JSON: %v", err)
	}
	// example.com is not a Next.js site: a real run must say
	// so (IsNextJS false), not error out. Nil = detection
	// inconclusive (egress intercepted/unreachable in sandbox):
	// named skip, never a faked false.
	if sum.IsNextJS == nil {
		t.Skipf("nextr4y detection inconclusive (status=%q note=%q) — live egress unavailable", sum.DetectionStatus, sum.Note)
	}
	if *sum.IsNextJS {
		t.Fatalf("nextr4y live on example.com: IsNextJS = %v, want false", sum.IsNextJS)
	}
	if runtime.GOOS == "windows" {
		t.Log("note: live test ran on Windows — Npcap/network conditions may vary, see REPORT.md")
	}
}
