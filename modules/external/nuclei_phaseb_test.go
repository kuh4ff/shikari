// Phase B tests: nuclei strategy argv mapping (DESIGN.md §5/§8
// Phase B). The strategy maps to argv via Picks; a nil strategy
// is the fixed baseline argv (old behaviour, byte-for-byte).
package external

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/strategy"
)

func TestNucleiArgvBaseline(t *testing.T) {
	// Nil strategy + normal opts = the exact baseline argv.
	got := nucleiArgv("/bin/nuclei", []string{"/tdir"}, "/tmp/targets.txt", "/tmp/nuclei.jsonl", "", core.RunOptions{}, nil, []string{"https://example.test"})
	want := []string{"/bin/nuclei", "-t", "/tdir", "-l", "/tmp/targets.txt", "-jsonl", "-o", "/tmp/nuclei.jsonl",
		"-silent", "-nc", "-disable-update-check", "-no-interactsh", "-timeout", nucleiPerReq, "-rate-limit", "5", "-etags", "intrusive,dos,fuzz,bruteforce,default-login", "-c", "10", "-bs", "10", "-or", "-ot", "-retries", "0", "-ept", "headless,code,javascript,file"} // wave2-R + phase374 omit-raw/protocol pins
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("baseline argv %q, want %q", got, want)
	}
	// Nil strategy + aggressive = baseline + all-severities.
	got = nucleiArgv("/bin/nuclei", []string{"/tdir"}, "/tmp/targets.txt", "/tmp/nuclei.jsonl", "", core.RunOptions{Aggressive: true}, nil, []string{"https://example.test"})
	if !strings.Contains(strings.Join(got, " "), "-severity critical,high,medium,low,info") {
		t.Errorf("aggressive baseline argv %q, want -severity critical,high,medium,low,info", got)
	}
	// Header is appended in both cases.
	got = nucleiArgv("/bin/nuclei", []string{"/tdir"}, "/tmp/targets.txt", "/tmp/nuclei.jsonl", "X-Bug-Bounty: HackerOne-kuashal", core.RunOptions{}, nil, []string{"https://example.test"})
	if !strings.Contains(strings.Join(got, " "), "-H X-Bug-Bounty: HackerOne-kuashal") {
		t.Errorf("header argv %q, want -H X-Bug-Bounty: HackerOne-kuashal", got)
	}
}

func TestNucleiArgvStrategy(t *testing.T) {
	// A templates dir with a cves/ subdir (so S96 resolves).
	tdir := t.TempDir()
	if err := os.Mkdir(filepath.Join(tdir, "cves"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tdir, "cves", "test.yaml"), []byte("id: test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	strat := &strategy.Strategy{Tool: "nuclei", Picks: map[string]string{
		"template-set": "S96", "severity": "sev-critical", "tags": "tag-cve", "input-source": "S66",
	}}
	got := nucleiArgv("/bin/nuclei", []string{tdir}, "/tmp/targets.txt", "/tmp/nuclei.jsonl", "", core.RunOptions{}, strat, []string{"https://example.test"})
	joined := strings.Join(got, " ")
	if !strings.Contains(joined, "-t "+filepath.Join(tdir, "cves")) {
		t.Errorf("strategy argv %q, want -t <tdir>/cves", joined)
	}
	if !strings.Contains(joined, "-severity critical") {
		t.Errorf("strategy argv %q, want -severity critical", joined)
	}
	if !strings.Contains(joined, "-tags cve") {
		t.Errorf("strategy argv %q, want -tags cve", joined)
	}
	if !strings.Contains(joined, "-l /tmp/targets.txt") {
		t.Errorf("strategy argv %q, want -l targets (S66)", joined)
	}
	// S77 (single URL) replaces -l with -u <first root>.
	strat77 := &strategy.Strategy{Tool: "nuclei", Picks: map[string]string{
		"template-set": "S95", "severity": "sev-high", "input-source": "S77",
	}}
	got = nucleiArgv("/bin/nuclei", []string{tdir}, "/tmp/targets.txt", "/tmp/nuclei.jsonl", "", core.RunOptions{}, strat77, []string{"https://example.test", "https://api.example.test"})
	if joined := strings.Join(got, " "); !strings.Contains(joined, "-u https://example.test") || strings.Contains(joined, "-l ") {
		t.Errorf("S77 argv %q, want -u <first root> and no -l", joined)
	}
	// S95 (default template-set) keeps the whole tdir.
	if joined := strings.Join(got, " "); !strings.Contains(joined, "-t "+tdir+" ") {
		t.Errorf("S95 argv %q, want -t <tdir> (whole dir)", joined)
	}
	// An unresolvable subdir falls back to the whole tdir.
	strat98 := &strategy.Strategy{Tool: "nuclei", Picks: map[string]string{
		"template-set": "S98", "severity": "sev-medium", "input-source": "S66",
	}}
	got = nucleiArgv("/bin/nuclei", []string{tdir}, "/tmp/targets.txt", "/tmp/nuclei.jsonl", "", core.RunOptions{}, strat98, []string{"https://example.test"})
	if joined := strings.Join(got, " "); !strings.Contains(joined, "-t "+tdir+" ") {
		t.Errorf("unresolvable S98 argv %q, want -t <tdir> fallback", joined)
	}
	// Strategy severity wins over aggressive (no duplicate
	// -severity flag).
	got = nucleiArgv("/bin/nuclei", []string{tdir}, "/tmp/targets.txt", "/tmp/nuclei.jsonl", "", core.RunOptions{Aggressive: true}, strat, []string{"https://example.test"})
	if strings.Count(strings.Join(got, " "), "-severity") != 1 {
		t.Errorf("strategy+aggressive argv %q, want exactly one -severity", got)
	}
}

func TestNucleiTemplateSubdir(t *testing.T) {
	if got := nucleiTemplateSubdir("S96"); got != "cves" {
		t.Errorf("S96 -> %q, want cves", got)
	}
	if got := nucleiTemplateSubdir("S97"); got != "misconfiguration" {
		t.Errorf("S97 -> %q, want misconfiguration", got)
	}
	if got := nucleiTemplateSubdir("S98"); got != "vulnerabilities" {
		t.Errorf("S98 -> %q, want vulnerabilities", got)
	}
	if got := nucleiTemplateSubdir("S95"); got != "" {
		t.Errorf("S95 -> %q, want empty (whole dir)", got)
	}
}
