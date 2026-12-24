package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"shikari/core/multiflow"
	"shikari/discovery"
)

func reconFactsFixture() multiflowFacts {
	return multiflowFacts{
		Inv: discovery.Inventory{
			Target: "example.com",
			Endpoints: []discovery.Endpoint{
				{Subdomain: "app.example.com", Path: "/static/main.js"},
				{Subdomain: "app.example.com", Path: "/static/vendor.js"},
				{Subdomain: "app.example.com", Path: "/api/items"},
			},
		},
		Store: &discovery.AssetStore{
			Hosts: []discovery.HostAsset{
				{Name: "app.example.com", Live: true, Status: 200,
					URL: "https://app.example.com/", Tech: []string{"React"},
					CNAME: []string{"app.hosting.net"}, IPs: []string{"203.0.113.7"},
					Sources: []string{"subfinder", "httpx"}, InScope: true},
				{Name: "new.example.com", Sources: []string{"subfinder"}, InScope: true},
				{Name: "deep.sub.example.com", Sources: []string{"subfinder"}, InScope: true},
				{Name: "other.example.org", Sources: []string{"subfinder"}, InScope: true},
				{Name: "evil.example.net", InScope: false},
			},
			Services: []discovery.ServiceAsset{
				{Host: "app.example.com", Port: 443, Proto: "tcp", Service: "https", InScope: true},
				{Host: "app.example.com", Port: 9000, Proto: "tcp", Service: "http", InScope: true},
			},
		},
		LiveSessions: 0,
	}
}

func TestMultiflowReconSignalsProducer(t *testing.T) {
	sigs := multiflowReconSignals(reconFactsFixture())
	byKind := map[string][]multiflow.Signal{}
	for _, s := range sigs {
		byKind[s.Kind] = append(byKind[s.Kind], s)
		if s.Target == "evil.example.net" {
			t.Fatalf("out-of-scope host minted signal %+v", s)
		}
	}
	for _, kind := range []string{
		"scope.root", "host.candidate", "host.resolved",
		"host.live", "port.open", "js.bundle", "url.corpus",
	} {
		if len(byKind[kind]) == 0 {
			t.Fatalf("no %s signal in %v", kind, byKind)
		}
	}
	// scope.root flavours: root + subzones + multi.
	flavours := map[string]bool{}
	for _, s := range byKind["scope.root"] {
		if s.Attrs["subzones"] == "true" {
			flavours["subzones"] = true
		}
		flavours[s.Attrs["scope"]] = true
		if s.Attrs["scope"] == "multi" &&
			!strings.Contains(s.Attrs["roots"], "other.example.org") {
			t.Fatalf("multi-root attrs = %v", s.Attrs)
		}
	}
	if !flavours["root"] || !flavours["multi"] || !flavours["subzones"] {
		t.Fatalf("scope.root flavours = %v", flavours)
	}
	// host.live recon attrs: session missing named, pivot +
	// knownfiles from observed tech/status.
	var live *multiflow.Signal
	for i, s := range byKind["host.live"] {
		if s.Target == "app.example.com" {
			live = &byKind["host.live"][i]
		}
	}
	if live == nil || live.Attrs["session"] != "missing" ||
		live.Attrs["pivot"] != "true" || live.Attrs["knownfiles"] != "true" {
		t.Fatalf("host.live = %+v", live)
	}
	// Non-standard port set carries exactly 9000 (443 standard).
	found := false
	for _, s := range byKind["port.open"] {
		if s.Attrs["web"] == "nonstandard" && s.Attrs["ports"] == "9000" {
			found = true
		}
	}
	if !found {
		t.Fatalf("nonstandard port.open missing: %v", byKind["port.open"])
	}
	// Producer-missing named, not faked.
	if len(multiflowReconProducerMissing) != 2 {
		t.Fatalf("producer-missing = %v", multiflowReconProducerMissing)
	}
	for _, s := range sigs {
		if s.Kind == "scope.root" && s.Attrs["sources"] != "" {
			t.Fatalf("source-quota fact faked: %+v", s)
		}
	}
}

// On-mode fake-binary chain: subfinder -> host.candidate ->
// dnsx -> host.resolved -> httpx -> host.live -> katana,
// executed through BuildReconArgv argv against POSIX fake
// binaries. Auth/brute stay blocked (no session/approval).
func TestMultiflowReconOnModeFakeBinaryChain(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake-binary chain is POSIX shell scripts; argv shape tests cover Windows")
	}
	dir := t.TempDir()
	logPath := filepath.Join(dir, "argv.log")
	for _, tool := range []string{"subfinder", "dnsx", "httpx", "katana"} {
		script := "#!/bin/sh\necho \"" + tool + " $@\" >> " + logPath + "\ncat >/dev/null\nexit 0\n"
		if err := os.WriteFile(filepath.Join(dir, tool), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	wl := multiflow.New(multiflow.ReconVariants(), multiflow.Options{Budget: 200})
	runner := func(job multiflow.Job) multiflow.Result {
		argv, err := multiflow.BuildReconArgv(job.FlowID, job.Target, job.Attrs, 5)
		if err != nil {
			return multiflow.Result{BlockedReason: "argv-gap:" + err.Error()}
		}
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Stdin = strings.NewReader(job.Target + "\n")
		if _, err := cmd.CombinedOutput(); err != nil {
			return multiflow.Result{Err: err}
		}
		// Prior-result chain, same shapes the producers mint.
		switch job.FlowID {
		case "subfinder.passive-union":
			return multiflow.Result{Signals: []multiflow.Signal{
				{Kind: "host.candidate", Target: "app.example.com",
					Attrs: map[string]string{"scope": "host"}},
			}}
		case "dnsx.resolve-gate":
			return multiflow.Result{Signals: []multiflow.Signal{
				{Kind: "host.resolved", Target: "app.example.com",
					Attrs: map[string]string{"ips": "1"}},
			}}
		case "httpx.live-fingerprint":
			return multiflow.Result{Signals: []multiflow.Signal{
				{Kind: "host.live", Target: "app.example.com",
					Attrs: map[string]string{"live": "true", "session": "missing",
						"url": "https://app.example.com/"}},
				{Kind: "host.interesting", Target: "app.example.com",
					Attrs: map[string]string{"reason": "title:admin"}},
			}}
		}
		return multiflow.Result{}
	}
	wl.Seed(multiflow.Signal{Kind: "scope.root", Target: "example.com",
		Attrs: map[string]string{"scope": "root", "roots": "example.com"}},
		multiflow.Signal{Kind: "host.candidate", Target: "example.com",
			Attrs: map[string]string{"scope": "root"}})
	recs := wl.Run(runner)
	ran := map[string]bool{}
	blocked := map[string]string{}
	for _, r := range recs {
		if r.State == multiflow.StateRan {
			ran[r.Job.FlowID] = true
		}
		if r.State == multiflow.StateBlocked {
			blocked[r.Job.FlowID] = r.Reason
		}
		if r.State == multiflow.StateFailed {
			t.Fatalf("job failed: %s %s", r.Job.FlowID, r.Reason)
		}
	}
	for _, flow := range []string{
		"subfinder.passive-union", "dnsx.resolve-gate",
		"httpx.live-fingerprint", "katana.standard-unauth",
		"dnsx.f3-wildcard-detection", "dnsx.f4-record-sweep",
	} {
		if !ran[flow] {
			t.Fatalf("%s did not run; ran=%v blocked=%v", flow, ran, blocked)
		}
	}
	if blocked["dnsx.f5-brute"] != "approve-required:approve:bruteforce" ||
		blocked["httpx.auth-delta"] != "approve-required:session:own" ||
		blocked["katana.auth-recrawl"] != "approve-required:session:own" {
		t.Fatalf("blocked hisaab = %v", blocked)
	}
	logBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	log := string(logBytes)
	for _, want := range []string{
		"subfinder -d example.com", "dnsx -silent -json -a -aaaa -cname",
		"httpx -u https://app.example.com/", "katana -u https://app.example.com/",
	} {
		if !strings.Contains(log, want) {
			t.Fatalf("argv log missing %q:\n%s", want, log)
		}
	}
	// Exact repeat dedups: re-seed root, nothing re-runs.
	wl.Seed(multiflow.Signal{Kind: "scope.root", Target: "example.com",
		Attrs: map[string]string{"scope": "root", "roots": "example.com"}})
	for _, r := range wl.Run(runner) {
		if r.State == multiflow.StateRan {
			t.Fatalf("same input re-ran %s", r.Job.FlowID)
		}
	}
}
