package discovery

// Wave9 lab loopback proof: planted bug lives ONLY on
// tool-discovered surface (dirsearch/gau-found dir+param on a
// discovered port), never on the seed. Controls must stay clean.

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
)

func TestWave9LabToolDiscoveredSurface(t *testing.T) {
	seed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html>seed home, no links to hidden</html>")
	}))
	defer seed.Close()
	discovered := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/hidden/search":
			// planted reflected XSS (unescaped)
			fmt.Fprintf(w, "<html>results for %s</html>", r.URL.Query().Get("q"))
		case "/safe":
			q := strings.ReplaceAll(r.URL.Query().Get("q"), "<", "&lt;")
			fmt.Fprintf(w, "<html>safe %s</html>", q)
		default:
			http.NotFound(w, r)
		}
	}))
	defer discovered.Close()

	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 5}
	inv := Inventory{Target: "127.0.0.1"}
	// Seed surface only.
	MergeURLs(&inv, scope, "GET", []string{seed.URL + "/"}, "crawl-homepage")
	for _, ep := range inv.Endpoints {
		if strings.Contains(ep.Path, "hidden") {
			t.Fatal("planted surface must not be on seed")
		}
	}
	// Tool-discovered surface: dirsearch summary + gau archive URL
	// + an out-of-scope control that must drop.
	store := NewAssetStore("127.0.0.1")
	dirJSON := fmt.Sprintf(`{"results":[{"url":%q,"status":200},{"url":%q,"status":200}]}`,
		discovered.URL+"/hidden/search?q=test", discovered.URL+"/safe?q=test")
	r := MergeGraveyard(&inv, store, scope, "dirsearch", []byte(dirJSON))
	if r.Funnel.Routed != 2 {
		t.Fatalf("dirsearch funnel routed=%d want 2 (%+v)", r.Funnel.Routed, r.Funnel)
	}
	f := MergeURLs(&inv, scope, "GET", []string{
		discovered.URL + "/hidden/search?q=archive", // gau duplicate template
		"https://evil.other.com/hidden/search?q=x",  // OOS control
	}, "gau")
	if f.Routed != 1 || f.InScope != 1 {
		t.Fatalf("gau funnel %+v", f)
	}
	// Hunt the tool-discovered param: planted bug must fire,
	// safe control must not (0 FP).
	marker := "<shikari-wave9>"
	probe := func(path string) string {
		resp, err := http.Get(discovered.URL + path + "?q=" + marker)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	found := false
	for _, ep := range inv.Endpoints {
		if ep.Path == "/hidden/search" && len(ep.Params) > 0 {
			found = true
			if !strings.Contains(probe(ep.Path), marker) {
				t.Fatal("planted reflected bug not reproduced on tool-discovered surface")
			}
			if len(ep.Sources) == 0 {
				t.Fatal("provenance missing on discovered endpoint")
			}
		}
	}
	if !found {
		t.Fatalf("tool-discovered endpoint not in inventory: %+v", inv.Endpoints)
	}
	if strings.Contains(probe("/safe"), marker) {
		t.Fatal("FP: safe control reflected unescaped")
	}
	for _, ep := range inv.Endpoints {
		if strings.Contains(ep.URL, "evil.other.com") {
			t.Fatal("OOS control entered inventory")
		}
	}
	// Asset store distinct counts + routes.
	for _, ep := range inv.Endpoints {
		store.AddEndpoint(ep)
	}
	store.AddHost(HostAsset{Name: "127.0.0.1", Live: true, Tech: []string{"WordPress"}, Sources: []string{"httpx"}})
	store.RouteAll(scope)
	h, _, e, p := store.DistinctCounts()
	if h != 1 || e < 3 || p < 1 {
		t.Fatalf("distinct counts h=%d e=%d p=%d", h, e, p)
	}
	if len(store.Hosts[0].Routes) == 0 {
		t.Fatal("host routes empty")
	}
	t.Logf("lab proof: seed=1 endpoint, tool-discovered hidden/search hunted, planted reflection confirmed, safe control clean, OOS dropped, funnel dirsearch=%+v gau=%+v", r.Funnel, f)
}
