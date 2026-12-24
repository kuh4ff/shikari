package discovery

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/tools"
)

// ParseCrawlLines: gospider -q plain lines, hakrawler "[url] "
// prefixes, banners/subdomains dropped, duplicates dropped,
// first-seen order kept.
func TestParseCrawlLines(t *testing.T) {
	in := strings.Join([]string{
		"https://kuashal.tech/",
		"[url] https://kuashal.tech/a",
		"[robots] https://kuashal.tech/robots.txt",
		"subdomain: api.kuashal.tech",
		"https://kuashal.tech/a",
		"",
		"  https://kuashal.tech/b?q=1  ",
		"not a url",
		"ftp://kuashal.tech/x",
	}, "\n")
	got, err := ParseCrawlLines([]byte(in))
	if err != nil {
		t.Fatalf("ParseCrawlLines: %v", err)
	}
	want := []string{
		"https://kuashal.tech/",
		"https://kuashal.tech/a",
		"https://kuashal.tech/robots.txt",
		"https://kuashal.tech/b?q=1",
	}
	if len(got) != len(want) {
		t.Fatalf("want %v, got %v", want, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("want %v, got %v", want, got)
		}
	}
}

func TestParseCrawlLinesStripsPrefixes(t *testing.T) {
	in := "[form] https://kuashal.tech/login\n[js] https://kuashal.tech/app.js\n"
	got, err := ParseCrawlLines([]byte(in))
	if err != nil {
		t.Fatalf("ParseCrawlLines: %v", err)
	}
	if len(got) != 2 || got[0] != "https://kuashal.tech/login" || got[1] != "https://kuashal.tech/app.js" {
		t.Fatalf("prefix strip failed: %v", got)
	}
}

// The missing-binary contract (same as katana): a summary is
// written, Ran stays false, nothing is faked.
func neutraliseCrawlTools(t *testing.T) {
	t.Helper()
	t.Setenv("PATH", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv("SHIKARI_TOOLS_DIR", t.TempDir())
	t.Setenv("SHIKARI_TOOLS_BUNDLED_DIR", t.TempDir())
}

func TestRunGospiderWritesSummaryWhenMissing(t *testing.T) {
	neutraliseCrawlTools(t)
	outDir := t.TempDir()
	inv := &Inventory{Target: "kuashal.tech"}
	st := RunGospider(&core.Scope{Target: "kuashal.tech"}, core.NewBus(), inv, outDir,
		[]string{"https://kuashal.tech"}, nil)
	if st.Found || st.Ran {
		t.Fatalf("want missing-tool status, got %+v", st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "gospider.json"))
	if err != nil {
		t.Fatalf("gospider.json not written: %v", err)
	}
	var sum KatanaSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("gospider.json is not valid JSON: %v", err)
	}
	if sum.Tool != "gospider" || sum.Found || sum.Ran || sum.Generated == "" {
		t.Fatalf("want missing-tool summary, got %+v", sum)
	}
	if len(inv.Endpoints) != 0 {
		t.Fatalf("want no endpoints merged, got %d", len(inv.Endpoints))
	}
}

func TestRunHakrawlerWritesSummaryWhenMissing(t *testing.T) {
	neutraliseCrawlTools(t)
	outDir := t.TempDir()
	inv := &Inventory{Target: "kuashal.tech"}
	st := RunHakrawler(&core.Scope{Target: "kuashal.tech"}, core.NewBus(), inv, outDir,
		[]string{"https://kuashal.tech"}, nil)
	if st.Found || st.Ran {
		t.Fatalf("want missing-tool status, got %+v", st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "hakrawler.json"))
	if err != nil {
		t.Fatalf("hakrawler.json not written: %v", err)
	}
	var sum KatanaSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("hakrawler.json is not valid JSON: %v", err)
	}
	if sum.Tool != "hakrawler" || sum.Found || sum.Ran || sum.Generated == "" {
		t.Fatalf("want missing-tool summary, got %+v", sum)
	}
}

// crawlTestServer is the shared local fixture for the live crawl
// tests: "/" links to "/a" (same host, must merge) and to
// http://localhost/evil (a DIFFERENT hostname than the 127.0.0.1
// test server, so out of scope — must NOT merge). localhost:80
// answers connection-refused on a stock machine, so the crawlers
// see the link but cannot fetch it; the scope guard is what keeps
// it out of the inventory either way.
func crawlTestServer() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body>`+
			`<a href="/a">a</a> `+
			`<a href="http://localhost/evil">evil</a>`+
			`</body></html>`)
	})
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body>page a</body></html>`)
	})
	return httptest.NewServer(mux)
}

func TestRunGospiderLiveLocalhost(t *testing.T) {
	if _, _, ok := tools.Resolve("gospider"); !ok {
		t.Skip("gospider not installed")
	}
	srv := crawlTestServer()
	defer srv.Close()
	outDir := t.TempDir()
	inv := &Inventory{Target: "127.0.0.1"}
	st := RunGospider(&core.Scope{Target: "127.0.0.1"}, core.NewBus(), inv, outDir, []string{srv.URL}, nil)
	if !st.Found || !st.Ran {
		t.Fatalf("want a real run, got %+v", st)
	}
	var paths []string
	for _, ep := range inv.Endpoints {
		paths = append(paths, ep.Path)
		if strings.Contains(ep.URL, "localhost") {
			t.Fatalf("out-of-scope URL merged into the inventory: %s", ep.URL)
		}
	}
	found := false
	for _, p := range paths {
		if p == "/a" {
			found = true
		}
	}
	if !found {
		t.Fatalf("want /a merged from the crawl, got paths %v", paths)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "gospider.json"))
	if err != nil {
		t.Fatalf("gospider.json not written: %v", err)
	}
	var sum KatanaSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("gospider.json is not valid JSON: %v", err)
	}
	if !sum.Ran || sum.URLsCrawled == 0 {
		t.Fatalf("want a ran summary with crawled URLs, got %+v", sum)
	}
}

func TestRunHakrawlerLiveLocalhost(t *testing.T) {
	if _, _, ok := tools.Resolve("hakrawler"); !ok {
		t.Skip("hakrawler not installed")
	}
	srv := crawlTestServer()
	defer srv.Close()
	outDir := t.TempDir()
	inv := &Inventory{Target: "127.0.0.1"}
	st := RunHakrawler(&core.Scope{Target: "127.0.0.1"}, core.NewBus(), inv, outDir, []string{srv.URL}, nil)
	if !st.Found || !st.Ran {
		t.Fatalf("want a real run, got %+v", st)
	}
	var paths []string
	for _, ep := range inv.Endpoints {
		paths = append(paths, ep.Path)
		if strings.Contains(ep.URL, "localhost") {
			t.Fatalf("out-of-scope URL merged into the inventory: %s", ep.URL)
		}
	}
	found := false
	for _, p := range paths {
		if p == "/a" {
			found = true
		}
	}
	if !found {
		t.Fatalf("want /a merged from the crawl, got paths %v", paths)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "hakrawler.json"))
	if err != nil {
		t.Fatalf("hakrawler.json not written: %v", err)
	}
	var sum KatanaSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("hakrawler.json is not valid JSON: %v", err)
	}
	if !sum.Ran || sum.URLsCrawled == 0 {
		t.Fatalf("want a ran summary with crawled URLs, got %+v", sum)
	}
}
