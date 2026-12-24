package external

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRemainingACewlConsumer(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "cewl-wordlist.txt"),
		[]byte("Admin\ncustomword\nbad/path\nab\ncustomword\n"), 0o644)
	got := cewlDirsearchWords(dir)
	if len(got) != 1 || got[0] != "customword" {
		t.Fatalf("cewl supplement = %v, want [customword] (common/unsafe/short dropped)", got)
	}
}

func TestRemainingABruteLockout(t *testing.T) {
	if !bruteLockoutSignal("Account locked out after too many attempts") {
		t.Fatal("lockout signal missed")
	}
	if bruteLockoutSignal("Authentication failed.") {
		t.Fatal("plain failure must not read as lockout")
	}

}

func TestRemainingACDNCheckGate(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "cdncheck.json"),
		[]byte(`{"tool":"cdncheck","found":true,"ran":true,"hosts":[],"hosts_checked":2,"cdn_count":0,"hosts_unanswered":["a.example.com"]}`), 0o644)
	if skip := cdncheckVerdictGate(dir); !strings.Contains(skip, "gates downstream") {
		t.Fatalf("gate skip=%q", skip)
	}
	_ = os.WriteFile(filepath.Join(dir, "cdncheck.json"),
		[]byte(`{"tool":"cdncheck","found":true,"ran":true,"hosts":[],"hosts_checked":2,"cdn_count":1}`), 0o644)
	if skip := cdncheckVerdictGate(dir); skip != "" {
		t.Fatalf("cdn present must not gate, skip=%q", skip)
	}
	res := parseCDNCheck([]byte("{\"host\":\"a.example.com\",\"cdn\":true,\"cdn_name\":\"cloudflare\",\"waf\":true,\"waf_name\":\"cf-waf\",\"ip\":\"192.0.2.1\"}\n"))
	if len(res) != 1 || res[0].CDN != "cloudflare" || res[0].WAF != "cf-waf" || res[0].IP == "" {
		t.Fatalf("cdncheck parse=%+v", res)
	}
}

func TestRemainingASecretScopeFilter(t *testing.T) {
	hits := []secretHit{{Rule: "r", File: "https://www.example.com/a.js", RawHash: "x"},
		{Rule: "r", File: "https://evil.example.net/a.js", RawHash: "y"}}
	kept, dropped := scopeFilterSecretHits(hits, testScope())
	if len(kept) != 1 || dropped != 1 {
		t.Fatalf("kept=%v dropped=%d", kept, dropped)
	}
}

func TestRemainingATestSSLCandidates(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "discovery"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "discovery", "testssl.json"),
		[]byte(`{"tool":"testssl","host":"www.example.com","findings":[{"id":"heartbleed","severity":"CRITICAL","finding":"vulnerable"},{"id":"x","severity":"MEDIUM","finding":"meh"}]}`), 0o644)
	cands, err := LoadTestSSLCandidates(dir, 0)
	if err != nil || len(cands) != 1 || cands[0].Severity != "High" || cands[0].Confidence != "Low" {
		t.Fatalf("cands=%+v err=%v", cands, err)
	}
}
