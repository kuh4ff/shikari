package external

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLaneECredentialStoreCandidatesPickExisting(t *testing.T) {
	root := t.TempDir()
	exeDir := filepath.Join(root, "shikari", "dist")
	store := filepath.Join(root, "shikari", "config", "keys.yaml")
	if err := os.MkdirAll(filepath.Dir(store), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cands := credentialStoreCandidates(filepath.Join(root, "run", "config", "keys.yaml"), "", exeDir, "")
	if got := pickCredentialStorePath(cands); got != store {
		t.Fatalf("pick = %q, want %q (cands %v)", got, store, cands)
	}
	// Nothing exists: historical default (first candidate).
	cands = credentialStoreCandidates(filepath.Join(root, "run", "config", "keys.yaml"), "", filepath.Join(root, "nope"), "")
	if got := pickCredentialStorePath(cands); got != cands[0] {
		t.Fatalf("pick missing = %q, want %q", got, cands[0])
	}
}

func TestLaneEDalfoxReflectingParamsRawVsEncoded(t *testing.T) {
	raw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>" + r.URL.Query().Get("q") + "</html>"))
	}))
	defer raw.Close()
	params, reachable := dalfoxReflectingParams(raw.URL+"/search?q=test", "")
	if !reachable || len(params) != 1 || params[0] != "q" {
		t.Fatalf("raw: params=%v reachable=%v", params, reachable)
	}
	enc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := strings.NewReplacer("<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(r.URL.Query().Get("q"))
		_, _ = w.Write([]byte("<html>" + v + "</html>"))
	}))
	defer enc.Close()
	params, reachable = dalfoxReflectingParams(enc.URL+"/search?q=test", "")
	if !reachable || len(params) != 0 {
		t.Fatalf("encoded: params=%v reachable=%v, want none+reachable", params, reachable)
	}
}

func TestLaneEDalfoxArgvSkipDiscoveryCurated(t *testing.T) {
	argv := dalfoxArgvMajorParams("dalfox", "http://x.test/?q=1", "", 5, 2, []string{"q"}, "payloads.txt")
	joined := strings.Join(argv, " ")
	for _, want := range []string{"--skip-discovery", "-p q", "--only-custom-payload", "--custom-payload payloads.txt", "--context-aware", "--limit-result 1"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("argv %q missing %q", joined, want)
		}
	}
	for _, p := range dalfoxCuratedPayloads {
		if strings.HasPrefix(p, "javascript:") {
			t.Fatalf("bare javascript: payload mints false R hits: %q", p)
		}
	}
}
