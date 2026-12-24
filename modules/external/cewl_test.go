package external

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// parseCewlWords: one word per line, blanks and duplicates
// dropped, first-seen order kept.
func TestParseCewlWords(t *testing.T) {
	in := "apple\nbanana\n\napple\nCherry\nbanana\n"
	got := parseCewlWords([]byte(in))
	want := []string{"apple", "banana", "Cherry"}
	if len(got) != len(want) {
		t.Fatalf("want %v, got %v", want, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("want %v, got %v", want, got)
		}
	}
}

func TestRunCewlNoBases(t *testing.T) {
	neutraliseToolsEnv(t)
	st := RunCewl(testScope(), nil, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "no in-scope bases") {
		t.Fatalf("no bases must skip, got %+v", st)
	}
}

func TestRunCewlOutOfScopeBases(t *testing.T) {
	neutraliseToolsEnv(t)
	st := RunCewl(testScope(), []string{"https://other.example.org"}, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "no in-scope bases") {
		t.Fatalf("out-of-scope bases must skip, got %+v", st)
	}
}

func TestRunCewlMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	skipIfWSLResolves(t, "cewl")
	st := RunCewl(testScope(), []string{"https://example.com"}, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "not installed") {
		t.Fatalf("missing cewl must skip with not-installed, got %+v", st)
	}
}

// Live test: skip when cewl is not installed (VM + laptop until
// it is apt-installed in WSL). The server listens on 0.0.0.0 and
// the URL uses the host IP — WSL2 NAT cannot reach the Windows
// loopback (hostip_test.go). The page links a second page so the
// depth-2 spider has words to collect from more than the seed.
func TestRunCewlLiveLocalhost(t *testing.T) {
	if _, skip := resolveLinuxTool("cewl"); skip != "" {
		t.Skip("cewl not installed: " + skip)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>alpha beta gamma <a href=\"/page\">page</a></body></html>"))
	})
	mux.HandleFunc("/page", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>delta epsilon zeta</body></html>"))
	})
	base := newHostHTTPServer(t, mux)
	outDir := t.TempDir()
	st := RunCewl(hostScope(t), []string{base}, outDir, nil)
	if !st.Found || !st.Ran {
		t.Fatalf("want a real run, got %+v", st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "cewl.json"))
	if err != nil {
		t.Fatalf("cewl.json not written: %v", err)
	}
	var sum CewlSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("cewl.json is not valid JSON: %v", err)
	}
	if !sum.Ran || sum.WordsStored == 0 {
		t.Fatalf("want a ran summary with words, got %+v", sum)
	}
	wl, err := os.ReadFile(filepath.Join(outDir, "cewl-wordlist.txt"))
	if err != nil {
		t.Fatalf("cewl-wordlist.txt not written: %v", err)
	}
	words := strings.Fields(string(wl))
	found := map[string]bool{}
	for _, w := range words {
		found[strings.ToLower(w)] = true
	}
	for _, want := range []string{"alpha", "delta", "epsilon"} {
		if !found[want] {
			t.Fatalf("want word %q in the wordlist, got %v", want, words)
		}
	}
}
