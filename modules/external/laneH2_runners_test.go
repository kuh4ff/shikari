package external

// Lane H2 runner tests: parser + gate + benign-control proof.
// Live binary execution happens on the laptop targeted run
// (webanalyze/gobuster against a local test server when present);
// here the gates and parsers are pinned so a skip is always named
// and a benign signal never opens a CMS gate.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestLaneH2ParseWebanalyze(t *testing.T) {
	out := []byte(`[{"hostname":"127.0.0.1","matches":[{"app_name":"WordPress","categories":["CMS"]},{"app_name":"Nginx"}]}]`)
	techs := parseWebanalyzeJSON(out)
	if len(techs) != 2 || techs[0] != "Nginx" || techs[1] != "WordPress" {
		t.Fatalf("techs = %v, want [Nginx WordPress]", techs)
	}
	if got := parseWebanalyzeJSON([]byte("not json")); got != nil {
		t.Fatalf("garbage parse = %v, want nil", got)
	}
	if got := parseWebanalyzeJSON([]byte(`[{"name":"generic"}]`)); len(got) != 0 {
		t.Fatalf("generic name leaked as tech: %v", got)
	}
}

func TestLaneH2TechSignalBenignControl(t *testing.T) {
	dir := t.TempDir()
	// Benign control: no signal files -> every gate stays closed.
	wp, joomla, iis, _ := LaneH2TechSignal(dir)
	if wp || joomla || iis {
		t.Fatalf("empty signal opened gate: wp=%v joomla=%v iis=%v", wp, joomla, iis)
	}
	stats := WebanalyzeStats{Tool: "webanalyze", Ran: true,
		Techs: map[string][]string{"http://127.0.0.1": {"WordPress", "Microsoft-IIS"}}}
	if err := writeReconSummary(dir, "webanalyze.json", stats); err != nil {
		t.Fatal(err)
	}
	wp, joomla, iis, techs := LaneH2TechSignal(dir)
	if !wp || joomla || !iis || len(techs) != 2 {
		t.Fatalf("signal = wp=%v joomla=%v iis=%v techs=%v", wp, joomla, iis, techs)
	}
}

func TestLaneH2WordlistsBundled(t *testing.T) {
	dir := t.TempDir()
	for _, kind := range []string{"params", "routes"} {
		p, err := LaneH2Wordlist(kind, dir)
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(p)
		if err != nil || len(strings.Fields(string(data))) < 50 {
			t.Fatalf("%s wordlist too small: %v", kind, err)
		}
	}
	if _, err := LaneH2Wordlist("nope", dir); err == nil {
		t.Fatal("unknown wordlist kind accepted")
	}
	// Env override wins; bundled is the fallback.
	t.Setenv("SHIKARI_X8_WORDLIST", "")
	p, source, err := laneH2WordlistOrBundled("SHIKARI_X8_WORDLIST", "params", dir)
	if err != nil || source != "bundled:laneH2" || !strings.HasSuffix(p, "laneH2-params.txt") {
		t.Fatalf("bundled fallback = %s %s %v", p, source, err)
	}
	custom := filepath.Join(dir, "custom.txt")
	_ = os.WriteFile(custom, []byte("id\n"), 0o644)
	t.Setenv("SHIKARI_X8_WORDLIST", custom)
	p, source, err = laneH2WordlistOrBundled("SHIKARI_X8_WORDLIST", "params", dir)
	if err != nil || p != custom || !strings.HasPrefix(source, "env:") {
		t.Fatalf("env override = %s %s %v", p, source, err)
	}
}

func TestLaneH2GobusterGates(t *testing.T) {
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 5}
	inv := &discovery.Inventory{Target: "127.0.0.1"}
	dir := t.TempDir()
	// Primary ran -> named superseded, no brute-force pass.
	st := RunGobusterLaneH2(scope, inv, []string{"http://127.0.0.1"}, true, true, dir, nil)
	if st.Ran || !strings.Contains(st.Note, "superseded") {
		t.Fatalf("primary-ran gate = %+v", st)
	}
	// No approval -> payload gate named.
	st = RunGobusterLaneH2(scope, inv, []string{"http://127.0.0.1"}, false, false, dir, nil)
	if st.Ran || !strings.Contains(st.Note, "payload-gated") {
		t.Fatalf("approve gate = %+v", st)
	}
	if _, err := os.Stat(filepath.Join(dir, "gobuster.json")); err != nil {
		t.Fatalf("gobuster summary missing: %v", err)
	}
}

func TestLaneH2InteractshGate(t *testing.T) {
	dir := t.TempDir()
	stats, skips := RunInteractshClientLaneH2("", dir, nil)
	if stats.Ran || !stats.Skipped || len(skips) == 0 || !strings.Contains(stats.Reason, "OAST") {
		t.Fatalf("empty OAST gate = %+v %v", stats, skips)
	}
	stats, _ = RunInteractshClientLaneH2("-evil", dir, nil)
	if stats.Ran || !strings.Contains(stats.Reason, "refused") {
		t.Fatalf("flag-like OAST host accepted: %+v", stats)
	}
}

func TestLaneH2WebanalyzeNoScope(t *testing.T) {
	dir := t.TempDir()
	st := RunWebanalyzeLaneH2(nil, []string{"http://127.0.0.1"}, dir, nil)
	if st.Ran {
		t.Fatalf("webanalyze ran without scope: %+v", st)
	}
	if st.Note == "" {
		t.Fatal("webanalyze skip unnamed")
	}
}
