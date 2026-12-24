package external

import (
	"strings"

	"shikari/core"
	"testing"
)

// P0 lane C: dalfox version probe parses v2/v3 banners, argv
// follows the probed major, unknown major yields no argv.
func TestP0LaneCDalfoxProbeAndArgv(t *testing.T) {
	if got := dalfoxMajorFromVersion("\x1b[93mv2.13.0\x1b[0m"); got != 2 {
		t.Fatalf("v2 banner major=%d", got)
	}
	if got := dalfoxMajorFromVersion("dalfox 3.0.0"); got != 0 {
		t.Fatalf("bare 3.0.0 without v prefix must not parse, got %d", got)
	}
	if got := dalfoxMajorFromVersion("dalfox v3.1.2"); got != 3 {
		t.Fatalf("v3 banner major=%d", got)
	}
	if got := dalfoxMajorFromVersion("no version here"); got != 0 {
		t.Fatalf("unknown banner major=%d", got)
	}
	v2 := strings.Join(dalfoxArgvMajor("dalfox", "https://e.test/?q=1", "", 5, 2), " ")
	for _, want := range []string{"dalfox url https://e.test/?q=1", "--worker 1", "--skip-mining-all", "--skip-bav", "--limit-result 1"} {
		if !strings.Contains(v2, want) {
			t.Fatalf("v2 argv missing %q: %s", want, v2)
		}
	}
	v3 := strings.Join(dalfoxArgvMajor("dalfox", "https://e.test/?q=1", "X-Test: 1", 5, 3), " ")
	for _, want := range []string{"dalfox scan https://e.test/?q=1", "--workers 1", "--skip-mining", "--rate-limit 5", "--limit 1", "-f jsonl", "-H X-Test: 1"} {
		if !strings.Contains(v3, want) {
			t.Fatalf("v3 argv missing %q: %s", want, v3)
		}
	}
	for _, bad := range []string{"--skip-bav", "--skip-headless", "--limit-result", " url "} {
		if strings.Contains(v3, bad) {
			t.Fatalf("v3 argv carries retired v2 flag %q: %s", bad, v3)
		}
	}
	if dalfoxArgvMajor("dalfox", "https://e.test/?q=1", "", 5, 0) != nil {
		t.Fatal("unknown major must yield nil argv (blocked, not guessed)")
	}
	if dalfoxArgvMajor("dalfox", "https://e.test/?q=1", "", 5, 4) != nil {
		t.Fatal("future major must yield nil argv until verified")
	}
}

// P0 lane C: gitleaks argv pins dir verb + --redact=100, and
// redacted report hits keep distinct location identities.
func TestP0LaneCGitleaksRedactArgvAndParse(t *testing.T) {
	argv := strings.Join(gitleaksArgv("gitleaks", "staged", "rep.json"), " ")
	for _, want := range []string{"gitleaks dir staged", "--report-format json", "--report-path rep.json", "--redact=100", "--no-banner"} {
		if !strings.Contains(argv, want) {
			t.Fatalf("gitleaks argv missing %q: %s", want, argv)
		}
	}
	if strings.Contains(argv, "detect") {
		t.Fatalf("gitleaks argv uses retired detect verb: %s", argv)
	}
	rep := []byte(`[
	 {"RuleID":"github-pat","Secret":"REDACTED","File":"a.txt","StartLine":1,"StartColumn":9,"Fingerprint":"a.txt:github-pat:1"},
	 {"RuleID":"github-pat","Secret":"REDACTED","File":"b.txt","StartLine":1,"StartColumn":9,"Fingerprint":"b.txt:github-pat:1"},
	 {"RuleID":"github-pat","Secret":"REDACTED","File":"a.txt","StartLine":1,"StartColumn":9,"Fingerprint":"a.txt:github-pat:1"}
	]`)
	hits := parseGitleaks(rep)
	if len(hits) != 3 {
		t.Fatalf("redacted parse hits=%d", len(hits))
	}
	if hits[0].RawHash == hits[1].RawHash {
		t.Fatal("distinct redacted secrets collapsed to one identity")
	}
	if hits[0].RawHash != hits[2].RawHash {
		t.Fatal("same redacted location must reproduce the same identity (re-confirm)")
	}
	if hits[0].RawHash == hashSecretValue("REDACTED") {
		t.Fatal("identity must not be the hash of the REDACTED literal")
	}
}

// P0 lane C: trufflehog --no-verification assertion catches
// =-form verification-enabling fragments, not just exact tokens.
func TestP0LaneCTrufflehogNoVerificationAssertion(t *testing.T) {
	good := []string{"trufflehog", "filesystem", "--json", "--no-verification", "--no-update", "dir"}
	if err := assertTrufflehogNoVerification(good); err != nil {
		t.Fatalf("good argv refused: %v", err)
	}
	for _, bad := range []string{"--no-no-verification", "--no-no-verification=true", "--verifier=x", "--config=x", "--results=verified", "--only-verified"} {
		argv := append(append([]string{}, good...), bad)
		if err := assertTrufflehogNoVerification(argv); err == nil {
			t.Fatalf("verification-enabling %q accepted", bad)
		}
	}
	if err := assertTrufflehogNoVerification([]string{"trufflehog", "filesystem", "dir"}); err == nil {
		t.Fatal("missing --no-verification accepted")
	}
}

// P0 lane C: nuclei argv always carries the intrusive-class
// exclude pin (detect shard), whatever the strategy picks.
func TestP0LaneCNucleiEtagsPin(t *testing.T) {
	argv := nucleiArgv("nuclei", []string{"tpl"}, "targets.txt", "out.jsonl", "", core.RunOptions{}, nil, []string{"https://e.test"})
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "-etags intrusive,dos,fuzz,bruteforce,default-login") {
		t.Fatalf("nuclei argv missing etags pin: %s", joined)
	}
	if !strings.Contains(joined, "-ept headless,code,javascript,file") {
		t.Fatalf("nuclei argv missing ept pin: %s", joined)
	}
}
