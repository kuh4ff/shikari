package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func multiflowFixtureStore() *discovery.AssetStore {
	st := discovery.NewAssetStore("example.test")
	st.AddHost(discovery.HostAsset{
		Name: "example.test", Live: true, InScope: true,
		Tech: []string{"React"}, Sources: []string{"httpx", "naabu"},
	})
	st.AddHost(discovery.HostAsset{
		Name: "api.example.test", Live: true, InScope: true,
		Title: "Admin Login", Sources: []string{"httpx"},
		CNAME: []string{"_sip._tcp.example.test"},
	})
	st.AddHost(discovery.HostAsset{Name: "outside.invalid", Live: true, InScope: false})
	st.AddService(discovery.ServiceAsset{
		Host: "example.test", Port: 22, Proto: "tcp", Service: "ssh",
		Product: "OpenSSH", InScope: true, Sources: []string{"nmap"},
	})
	st.AddService(discovery.ServiceAsset{
		Host: "example.test", Port: 443, Proto: "tcp", Service: "https",
		InScope: true, Sources: []string{"naabu"},
	})
	st.AddCandidate(discovery.CandidateAsset{
		Class: "reflected-xss", Value: "https://example.test/?q=1",
		Host: "example.test", InScope: true,
	})
	return st
}

func multiflowFixtureInv() discovery.Inventory {
	return discovery.Inventory{
		Target: "example.test",
		Endpoints: []discovery.Endpoint{
			{Subdomain: "example.test", Method: "GET", Path: "/", URL: "https://example.test/"},
			{Subdomain: "example.test", Method: "GET", Path: "/app.js", Kind: "static"},
		},
	}
}

// Producers: every tasked signal kind comes from observed
// facts with payload; out-of-scope rows mint nothing.
func TestMultiflowSignalProducers(t *testing.T) {
	sigs := multiflowSignals(multiflowFacts{
		Inv: multiflowFixtureInv(), Store: multiflowFixtureStore(),
		OASTReady: true, LiveSessions: 1,
	})
	kinds := multiflowSignalKinds(sigs)
	for _, kind := range []string{
		"host.live", "port.open", "service.identified",
		"dns.srv-hint", "host.interesting", "yield.thin",
		"surface.spa", "endpoint.reflecting", "oast.ready",
		"session.own",
	} {
		if kinds[kind] == 0 {
			t.Fatalf("signal %s not produced; kinds=%v", kind, kinds)
		}
	}
	for _, s := range sigs {
		if strings.Contains(s.Target, "outside") {
			t.Fatalf("out-of-scope signal minted: %+v", s)
		}
		if s.Kind == "port.open" && s.Attrs["scope"] == "host" &&
			s.Attrs["ports"] != "22,443" {
			t.Fatalf("aggregate port.open payload = %v, want ports 22,443", s.Attrs)
		}
		if s.Kind == "service.identified" && s.Attrs["service"] == "ssh" &&
			s.Attrs["os"] != "ambiguous" {
			t.Fatalf("ssh product without version must mark os ambiguous: %v", s.Attrs)
		}
	}
	// No facts, no signals: empty store + no OAST asserts nothing.
	none := multiflowSignals(multiflowFacts{Inv: discovery.Inventory{Target: "x.test"}})
	if len(none) != 0 {
		t.Fatalf("empty facts produced signals: %+v", none)
	}
	// Head entries may be signal-producer-conditional (lane3);
	// the contract is that missing producers are named somewhere
	// in the list, not that they sort first.
	namedMissing, namedConditional := false, false
	combined := append(append(append([]string{}, multiflowProducerMissing...),
		multiflowReconProducerMissing...), multiflowScanProducerMissing...)
	for _, entry := range combined {
		namedMissing = namedMissing || strings.HasPrefix(entry, "signal-producer-missing:")
		namedConditional = namedConditional || strings.HasPrefix(entry, "signal-producer-conditional:")
	}
	if !namedMissing || !namedConditional {
		t.Fatalf("producer-missing/conditional must be named: %v", multiflowProducerMissing)
	}
}

func readMultiflowLedger(t *testing.T, runDir string) []multiflowJobRecord {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(runDir, "multiflow-jobs.jsonl"))
	if err != nil {
		t.Fatalf("ledger: %v", err)
	}
	var out []multiflowJobRecord
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var rec multiflowJobRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("ledger line %q: %v", line, err)
		}
		out = append(out, rec)
	}
	return out
}

func resetMultiflow(t *testing.T) {
	t.Helper()
	multiflowWL, multiflowWLDir, multiflowWLMode = nil, "", ""
	t.Cleanup(func() { multiflowWL, multiflowWLDir, multiflowWLMode = nil, "", "" })
}

// Observe: jobs accounted with terminal records, nothing ran,
// second checkpoint dedups the same input.
func TestMultiflowObserveLedgerAndDedup(t *testing.T) {
	resetMultiflow(t)
	t.Setenv("SHIKARI_MULTIFLOW", "observe")
	runDir := t.TempDir()
	if err := multiflowFixtureStore().Write(runDir); err != nil {
		t.Fatal(err)
	}
	s := &core.Scope{Target: "example.test", InScope: []string{"*.example.test"}, RateLimitPerSec: 5}
	maybeMultiflow(runDir, "hunt-start", s, multiflowFixtureInv(), nil, 1, true, nil)
	recs := readMultiflowLedger(t, runDir)
	byFlow := map[string][]multiflowJobRecord{}
	for _, r := range recs {
		byFlow[r.FlowID] = append(byFlow[r.FlowID], r)
		if r.State == "ran" {
			t.Fatalf("observe must never record ran: %+v", r)
		}
		if r.JobID == "" || r.Fingerprint == "" {
			t.Fatalf("ledger row missing identity: %+v", r)
		}
	}
	if got := byFlow["nmap.exact-port-version"]; len(got) != 1 || got[0].State != "observed" {
		t.Fatalf("exact = %+v, want one observed", got)
	}
	if got := byFlow["nmap.scripted-service"]; len(got) == 0 || got[0].State != "blocked" ||
		!strings.Contains(got[0].Reason, "approve-required:approve:portscan") {
		t.Fatalf("scripted = %+v, want blocked approve-required", got)
	}
	if len(byFlow["naabu.top100-sweep"]) == 0 {
		t.Fatalf("naabu top100 jobs missing: %v", byFlow)
	}
	// Same facts at the next checkpoint: a job observed at
	// checkpoint 1 dedups, never re-observes. Jobs deferred
	// by the checkpoint-1 budget allowance (40%) may first
	// observe at checkpoint 2 after the top-up -- that is
	// the lane4 allowance design, so the invariant is
	// no flow+fingerprint observed twice, not observed=0.
	maybeMultiflow(runDir, "post-modules", s, multiflowFixtureInv(), nil, 1, true, nil)
	recs2 := readMultiflowLedger(t, runDir)
	deduped := 0
	observedOnce := map[string]bool{}
	for _, r := range recs {
		if r.State == "observed" {
			observedOnce[r.JobID] = true
		}
	}
	for _, r := range recs2[len(recs):] {
		switch r.State {
		case "deduped":
			deduped++
		case "observed":
			if observedOnce[r.JobID] {
				t.Fatalf("job re-observed at second checkpoint: %+v", r)
			}
		}
	}
	if deduped == 0 {
		t.Fatalf("second checkpoint deduped=0, want dedup>0")
	}
}

// Off is a strict no-op: no ledger file at all.
func TestMultiflowOffNoOp(t *testing.T) {
	resetMultiflow(t)
	t.Setenv("SHIKARI_MULTIFLOW", "off")
	runDir := t.TempDir()
	s := &core.Scope{Target: "example.test"}
	maybeMultiflow(runDir, "hunt-start", s, multiflowFixtureInv(), nil, 0, false, nil)
	if _, err := os.Stat(filepath.Join(runDir, "multiflow-jobs.jsonl")); !os.IsNotExist(err) {
		t.Fatalf("off mode wrote a ledger (err=%v)", err)
	}
}

// On mode pilot: fake naabu/nmap binaries prove the chain --
// naabu sweep runs, its open set triggers nmap exact on that
// host's own ports, service identification triggers scripted
// which stays blocked without --approve portscan, and the
// asset store gains the merged services.
func TestMultiflowOnPilotChainFakeBinaries(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake shell binaries are POSIX; laptop suite covers Windows shape via argv tests")
	}
	resetMultiflow(t)
	t.Setenv("SHIKARI_MULTIFLOW", "on")
	toolsDir := t.TempDir()
	naabu := "#!/bin/sh\necho '{\"host\":\"example.test\",\"port\":22}'\necho '{\"host\":\"example.test\",\"port\":443}'\n"
	nmap := "#!/bin/sh\ncat <<'XML'\n<?xml version=\"1.0\"?><nmaprun><host><address addr=\"1.2.3.4\" addrtype=\"ipv4\"/><hostnames><hostname name=\"example.test\"/></hostnames><ports>" +
		"<port protocol=\"tcp\" portid=\"22\"><state state=\"open\"/><service name=\"ssh\" product=\"OpenSSH\" version=\"9.6\"/></port>" +
		"<port protocol=\"tcp\" portid=\"443\"><state state=\"open\"/><service name=\"https\"/></port>" +
		"</ports></host></nmaprun>\nXML\n"
	for name, body := range map[string]string{"naabu": naabu, "nmap": nmap} {
		if err := os.WriteFile(filepath.Join(toolsDir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("SHIKARI_TOOLS_BUNDLED_DIR", toolsDir)
	t.Setenv("SHIKARI_TOOLS_DIR", toolsDir)
	runDir := t.TempDir()
	st := discovery.NewAssetStore("example.test")
	st.AddHost(discovery.HostAsset{Name: "example.test", Live: true, InScope: true, Sources: []string{"httpx"}})
	if err := st.Write(runDir); err != nil {
		t.Fatal(err)
	}
	s := &core.Scope{Target: "example.test", RateLimitPerSec: 5}
	maybeMultiflow(runDir, "hunt-start", s, multiflowFixtureInv(), nil, 0, false, nil)
	recs := readMultiflowLedger(t, runDir)
	byFlow := map[string][]multiflowJobRecord{}
	for _, r := range recs {
		byFlow[r.FlowID] = append(byFlow[r.FlowID], r)
	}
	if got := byFlow["naabu.top100-sweep"]; len(got) != 1 || got[0].State != "ran" {
		t.Fatalf("naabu top100 = %+v, want one ran", got)
	}
	var exact []multiflowJobRecord
	for _, r := range byFlow["nmap.exact-port-version"] {
		if r.State == "ran" {
			exact = append(exact, r)
		} else if r.State != "deduped" {
			t.Fatalf("exact non-ran record must be deduped: %+v", r)
		}
	}
	if len(exact) != 1 {
		t.Fatalf("exact ran = %+v, want exactly one (triggered by naabu result, repeats deduped)", exact)
	}
	if argv := strings.Join(exact[0].Argv, " "); !strings.Contains(argv, "-p 22,443") {
		t.Fatalf("exact argv = %q, want exact ports from naabu", argv)
	}
	if exact[0].ParentJobID == "" {
		t.Fatalf("exact job missing parent provenance: %+v", exact[0])
	}
	scripted := byFlow["nmap.scripted-service"]
	if len(scripted) == 0 {
		t.Fatalf("scripted job never created from service.identified: %v", byFlow)
	}
	for _, r := range scripted {
		if r.State != "blocked" {
			t.Fatalf("scripted without approve must block, got %+v", r)
		}
	}
	merged, _, err := discovery.LoadAssetStore(runDir)
	if err != nil {
		t.Fatal(err)
	}
	foundSSH := false
	for _, sv := range merged.Services {
		if sv.Port == 22 && sv.Service == "ssh" && sv.Version == "9.6" {
			foundSSH = true
		}
	}
	if !foundSSH {
		t.Fatalf("asset store missing merged ssh service: %+v", merged.Services)
	}
}
