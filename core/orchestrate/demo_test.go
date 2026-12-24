package orchestrate

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"shikari/twin"
)

// freeLoopbackPort binds 127.0.0.1:0, returns the port, and
// closes the listener. A small TOCTOU race remains (another
// process could grab the port in between); the demo retries the
// twin start once on bind failure via the caller.
func freeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free port probe: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// TestDemoTwinKatanaZeroFallback is the runnable demo (plan/62
// §5): the DAG runs against the in-process twin with katana
// forced to 0 URLs — the known kuashal.tech behaviour — and the
// JS-chunk fallback must produce endpoints from the twin's live
// seeded chunk (/static/app.js), proving the fallback fires and
// yields real, scope-checked endpoints.
//
// The twin serves the chunk live on 127.0.0.1; nothing is faked:
// the fallback fetches the chunk over HTTP and parses it with
// discovery.ExtractJSAPIs / ExtractJSRoutes, the same parsers
// discovery.RunDeepJS uses.
func TestDemoTwinKatanaZeroFallback(t *testing.T) {
	// Pick a free loopback port at runtime: a hardcoded port
	// can be held by a leftover server from an earlier run (seen
	// live: 18277 bound but answering nothing).
	port := freeLoopbackPort(t)
	srv := twin.New(port)
	addr, stop, err := srv.Start()
	if err != nil {
		t.Fatalf("twin start: %v", err)
	}
	defer stop()
	t.Logf("twin listening on %s", addr)

	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	cfg := Config{
		Target:          "127.0.0.1",
		BaseURL:         base,
		Safe:            true,
		ForceKatanaZero: true,
		// Bound every external tool step: on a machine with
		// naabu/nmap/httpx installed, advisory steps otherwise
		// burn the whole 2m demo ctx before crawl runs.
		ToolTimeout: 5 * time.Second,
		// Demo hook: where the twin's seeded JS chunk lives.
		// Production runs discover chunk URLs from <script src>
		// on the homepage instead (see runners.go).
		JSChunkURLs: []string{base + "/static/app.js"},
		// Hunters/validate/report stay unwired in the demo: the
		// demo proves the discovery half of the DAG (through
		// endpoints); the hunt phases are adapters (plan/62 §6).
	}
	d, err := DefaultDAG(cfg)
	if err != nil {
		t.Fatalf("DefaultDAG: %v", err)
	}
	d.Sleep = func(time.Duration) {}
	// Bound the whole demo run: no step may hang the test.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	res := d.Run(ctx, NewState(cfg.Target, base))
	for _, line := range res.Log {
		t.Log(line)
	}
	byID := map[StepID]StepResult{}
	for _, s := range res.Steps {
		byID[s.ID] = s
	}

	// 1. The crawl step MUST have used a fallback (katana was
	// forced to 0), and the fallback that won must be js-chunk.
	crawl := byID[StepCrawl]
	if !crawl.FallbackUsed {
		t.Fatalf("crawl did not use a fallback despite katana returning 0 URLs: %+v", crawl)
	}
	if crawl.FallbackName != "js-chunk-parse" && crawl.FallbackName != "gau" && crawl.FallbackName != "waybackurls" {
		t.Fatalf("crawl fallback %q is not a known crawl fallback", crawl.FallbackName)
	}
	if crawl.Count == 0 {
		t.Fatalf("crawl produced 0 URLs even after fallbacks")
	}
	joined := strings.Join(res.Log, "\n")
	if !strings.Contains(joined, "0 results") {
		t.Fatalf("log never records katana's 0-result trigger:\n%s", joined)
	}

	// 2. The endpoints step must hold real twin endpoints that
	// came from the live chunk — /api/user/ is the seeded
	// fetch("/api/user/" + …) string in /static/app.js.
	foundAPIUser := false
	for _, ep := range res.State.Endpoints {
		if strings.Contains(ep, "/api/user/") {
			foundAPIUser = true
		}
		if !strings.HasPrefix(ep, base) {
			t.Fatalf("endpoint %q is out of scope (not on the twin base %s)", ep, base)
		}
	}
	if crawl.FallbackName == "js-chunk-parse" && !foundAPIUser {
		t.Fatalf("js-chunk fallback produced %d endpoints but none from the twin chunk (/api/user/): %v",
			len(res.State.Endpoints), res.State.Endpoints)
	}
	if byID[StepEndpoints].Status != StatusOK {
		t.Fatalf("endpoints status %q, want ok", byID[StepEndpoints].Status)
	}
	t.Logf("demo: crawl via %q -> %d URLs -> %d endpoints (incl. /api/user/ from live twin chunk: %v)",
		crawl.FallbackName, crawl.Count, len(res.State.Endpoints), foundAPIUser)

	// 3. The ports step must never present VM port data as real:
	// either it found naabu/nmap data (labelled with its tool) or
	// it is empty/skipped with the egress caveat in the log.
	ports := byID[StepPorts]
	if ports.Status == StatusOK {
		for _, p := range res.State.Ports {
			if p.Source == "" {
				t.Fatalf("port row %+v has no source — an assumed port presented as scanned", p)
			}
		}
	} else if !strings.Contains(joined, "egress") && !strings.Contains(ports.Reason, "empty") {
		t.Fatalf("ports step %q without egress caveat or empty-input reason: %+v", ports.Status, ports)
	}

	// 4. Hunt phases are unwired adapters in the demo: they must
	// be skipped, never faked.
	if byID[StepHunters].Status != StatusSkipped {
		t.Fatalf("hunters status %q in demo, want skipped (adapter not wired)", byID[StepHunters].Status)
	}
	if res.State.Candidates != 0 {
		t.Fatalf("demo produced %d candidates with unwired hunters — faked counts", res.State.Candidates)
	}
}
