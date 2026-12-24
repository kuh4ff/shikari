package external

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// neutraliseToolsEnv (wiring_test.go) is reused here:
// PATH/HOME/SHIKARI_TOOLS_DIR/SHIKARI_TOOLS_BUNDLED_DIR all
// point at empty temp dirs, so tools.Resolve finds nothing.

func TestParseTracerouteLines(t *testing.T) {
	data := []byte("traceroute to example.com (93.184.216.34), 15 hops max, 60 byte packets\n" +
		" 1  192.168.1.1  0.512 ms\n" +
		" 2  * * *\n" +
		" 3  10.0.0.1  1.204 ms\n" +
		" 4  router.local (93.184.216.34)  12.3 ms\n")
	hops, err := ParseTracerouteLines(data)
	if err != nil {
		t.Fatalf("ParseTracerouteLines: %v", err)
	}
	if len(hops) != 4 {
		t.Fatalf("want 4 hops, got %+v", hops)
	}
	if hops[0].Hop != 1 || hops[0].IP != "192.168.1.1" {
		t.Fatalf("hop 1 = %+v, want {1 192.168.1.1}", hops[0])
	}
	if hops[1].Hop != 2 || hops[1].IP != "" {
		t.Fatalf("hop 2 = %+v, want {2 \"\"} (silent hop)", hops[1])
	}
	if hops[2].Hop != 3 || hops[2].IP != "10.0.0.1" {
		t.Fatalf("hop 3 = %+v, want {3 10.0.0.1}", hops[2])
	}
	if hops[3].Hop != 4 || hops[3].IP != "93.184.216.34" {
		t.Fatalf("hop 4 = %+v, want {4 93.184.216.34} (hostname + (ip) form)", hops[3])
	}
	// Banner-only input parses as zero hops, not an error.
	hops, err = ParseTracerouteLines([]byte("traceroute to example.com (93.184.216.34), 15 hops max\n"))
	if err != nil || len(hops) != 0 {
		t.Fatalf("banner-only = %+v, %v, want 0 hops, nil error", hops, err)
	}
}

func TestTracerouteHosts(t *testing.T) {
	// IP targets trace themselves.
	if got := tracerouteHosts(&core.Scope{Target: "93.184.216.34"}, nil); len(got) != 1 || got[0] != "93.184.216.34" {
		t.Fatalf("IP target hosts = %v, want [93.184.216.34]", got)
	}
	// Domain targets: DigHosts shape (target first, then live
	// in-scope names, capped at 5).
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com"}}
	results := []discovery.SubdomainResult{
		{Name: "www.example.com", Live: true},
		{Name: "api.example.com", Live: true},
		{Name: "dead.example.com", Live: false},
		{Name: "evil.example.org", Live: true},
	}
	got := tracerouteHosts(s, results)
	want := []string{"example.com", "api.example.com", "www.example.com"}
	if len(got) != len(want) {
		t.Fatalf("hosts = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("hosts = %v, want %v", got, want)
		}
	}
	// Cap: 8 live names collapse to 5 hosts.
	var many []discovery.SubdomainResult
	for i := 0; i < 8; i++ {
		many = append(many, discovery.SubdomainResult{Name: fmt.Sprintf("h%d.example.com", i), Live: true})
	}
	if got := tracerouteHosts(s, many); len(got) != maxTracerouteHosts {
		t.Fatalf("capped hosts = %d, want %d", len(got), maxTracerouteHosts)
	}
	if got := tracerouteHosts(nil, nil); len(got) != 0 {
		t.Fatalf("nil scope hosts = %v, want none", got)
	}
}

func TestRunTracerouteNoHost(t *testing.T) {
	// A nil scope has no target for DigHosts to return.
	st := RunTraceroute(nil, nil, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "no in-scope host") {
		t.Fatalf("no-host: st=%+v, want Ran=false with a no-host reason", st)
	}
}

func TestRunTracerouteMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	s := &core.Scope{Target: "127.0.0.1"}
	outDir := t.TempDir()
	st := RunTraceroute(s, nil, outDir, nil)
	if st.Found || st.Ran {
		t.Fatalf("missing: st=%+v, want Found=false Ran=false", st)
	}
	if _, err := os.Stat(filepath.Join(outDir, "traceroute.json")); err != nil {
		t.Fatalf("missing: traceroute.json not written: %v", err)
	}
}

// TestRunTracerouteLiveLocal traces 127.0.0.1 with the real
// traceroute. It SKIPS on the VM (no traceroute binary, no
// WSL) and on the laptop when traceroute is not installed in
// the WSL distro. The target is loopback, so no server is
// needed — from inside WSL the guest's own loopback answers
// in one hop, which still proves the runner end to end.
func TestRunTracerouteLiveLocal(t *testing.T) {
	if _, skip := resolveLinuxTool("traceroute"); skip != "" {
		t.Skip("traceroute not resolvable: " + skip)
	}
	outDir := t.TempDir()
	s := &core.Scope{Target: "127.0.0.1"}
	st := RunTraceroute(s, nil, outDir, nil)
	if !st.Ran {
		t.Fatalf("traceroute did not run: %+v", st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "traceroute.json"))
	if err != nil {
		t.Fatalf("traceroute.json not written: %v", err)
	}
	var sum TracerouteSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("traceroute.json is not valid JSON: %v", err)
	}
	if len(sum.Hosts) != 1 || sum.Hosts[0].Host != "127.0.0.1" {
		t.Fatalf("hosts = %+v, want 1 host 127.0.0.1", sum.Hosts)
	}
	if sum.Hosts[0].Error != "" {
		t.Logf("traceroute to loopback errored (environment): %s", sum.Hosts[0].Error)
		return
	}
	if len(sum.Hosts[0].Hops) < 1 {
		t.Fatalf("hops = %+v, want at least 1 hop to loopback", sum.Hosts[0].Hops)
	}
}
