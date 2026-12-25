package main

// Chain lane 2 lab proof (25 Dec 2026): wordlist/template
// provisioning + Match-attr producers. Lab localhost-shape
// fixtures only (example.test, canned tool output, temp
// wordlist/template files) -- no network, no real target.
// Har gap ek-ek: 14 provision flows argv-build, provision-
// missing named, sources/stable/import_file/session-header
// producers, phir chain dobara ginati distinct hop/flow.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/multiflow"
	"shikari/core/provision"
	"shikari/discovery"
)

// chain2ProvisionFixture installs user-env wordlists +
// templates root in a temp dir and points env at them.
func chain2ProvisionFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	wl := filepath.Join(dir, "words.txt")
	if err := os.WriteFile(wl, []byte("admin\nlogin\napi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tmpl := filepath.Join(dir, "templates")
	for _, sub := range []string{"http/technologies", "dast"} {
		if err := os.MkdirAll(filepath.Join(tmpl, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(tmpl, "http/technologies/wordpress-detect.yaml"),
		[]byte("id: wordpress-detect\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHIKARI_PROVISION_DIR", filepath.Join(dir, "empty-cache"))
	t.Setenv("SHIKARI_WEB_WORDLIST", wl)
	t.Setenv("SHIKARI_DNS_WORDLIST", wl)
	t.Setenv("SHIKARI_PARAM_WORDLIST", wl)
	t.Setenv("SHIKARI_NUCLEI_TEMPLATES", tmpl)
	return dir
}

// TestChain2ProvisionArgvAll14: har provision-needing tuned
// flow (ffuf 5 + arjun 2 + nuclei 6 + dnsx.f5 = 14 distinct)
// stamp ke baad asal argv builder se build hota hai, aur
// argv ek dusre se distinct hain.
func TestChain2ProvisionArgvAll14(t *testing.T) {
	chain2ProvisionFixture(t)
	base := map[string]string{
		"url": "https://api.example.test/search?q=1", "base_url": "https://api.example.test",
		"host": "api.example.test", "domain": "example.test",
		"extensions": ".php", "param": "q", "params": "q,id",
		"tech": "wordpress", "tags": "wordpress",
		"oast_server": "oast.example.test", "header": "Cookie: own=1",
		"output_file": "/tmp/out.json",
	}
	argvSeen := map[string]string{}
	for _, flow := range provision.ProvisionedFlows() {
		attrs := map[string]string{}
		for k, v := range base {
			attrs[k] = v
		}
		if flow == provision.F6Flow {
			attrs["template"] = "wordpress-detect"
		}
		job := multiflow.Job{FlowID: flow, Target: "api.example.test", Attrs: attrs}
		if flow == "dnsx.f5-brute" {
			job.Target = "example.test"
		}
		if block := multiflowProvisionStamp(&job); block != "" {
			t.Fatalf("%s stamp blocked: %s", flow, block)
		}
		var argv []string
		var err error
		if flow == "dnsx.f5-brute" {
			argv, err = multiflow.BuildReconArgv(flow, job.Target, job.Attrs, 5)
		} else {
			argv, err = multiflow.BuildScanArgv(flow, job.Target, job.Attrs, 5)
		}
		if err != nil {
			t.Fatalf("%s argv build: %v", flow, err)
		}
		joined := strings.Join(argv, " ")
		if strings.Contains(joined, "{{") {
			t.Fatalf("%s argv carries placeholder: %s", flow, joined)
		}
		if prev, dup := argvSeen[joined]; dup {
			t.Fatalf("%s argv duplicates %s: %s", flow, prev, joined)
		}
		argvSeen[joined] = flow
		// Stamped path asal file/dir hai, guess nahi.
		if key, ok := provision.WordlistKeyForFlow(flow); ok {
			_ = key
			if _, err := os.Stat(job.Attrs["wordlist"]); err != nil {
				t.Fatalf("%s wordlist path not a file: %s", flow, job.Attrs["wordlist"])
			}
		}
		if _, err := os.Stat(job.Attrs["template"]); job.Attrs["template"] != "" && err != nil {
			t.Fatalf("%s template path missing: %s", flow, job.Attrs["template"])
		}
	}
	if len(argvSeen) != 14 {
		t.Fatalf("distinct argv = %d, want 14", len(argvSeen))
	}
}

// TestChain2ProvisionMissingNamed: bina cache/env ke har
// provision flow named provision-missing blocked hai,
// consent command ke saath -- chup-chaap argv-gap nahi.
func TestChain2ProvisionMissingNamed(t *testing.T) {
	t.Setenv("SHIKARI_PROVISION_DIR", t.TempDir())
	for _, env := range []string{"SHIKARI_WEB_WORDLIST", "SHIKARI_DNS_WORDLIST",
		"SHIKARI_PARAM_WORDLIST", "SHIKARI_NUCLEI_TEMPLATES"} {
		t.Setenv(env, "")
	}
	for _, flow := range provision.ProvisionedFlows() {
		attrs := map[string]string{}
		if flow == provision.F6Flow {
			attrs["template"] = "wordpress-detect"
		}
		job := multiflow.Job{FlowID: flow, Target: "api.example.test", Attrs: attrs}
		block := multiflowProvisionStamp(&job)
		if !strings.Contains(block, "provision-missing:"+flow) ||
			!strings.Contains(block, "shikari provision fetch --yes") {
			t.Fatalf("%s block = %q, want named provision-missing + consent command", flow, block)
		}
	}
}

// TestChain2MatchProducers: sources / stable / import_file /
// session-header -- chaaro producer-missing fix ek-ek.
func TestChain2MatchProducers(t *testing.T) {
	// sources: env csv validated, invalid tokens dropped.
	t.Setenv("SHIKARI_SUBFINDER_SOURCES", "crtsh, hackertarget ,BAD;TOKEN,crtsh")
	facts := multiflowFacts{Inv: discovery.Inventory{Target: "example.test"}}
	var srcSig *multiflow.Signal
	for _, sig := range multiflowReconSignals(facts) {
		if sig.Attrs["sources"] != "" {
			s := sig
			srcSig = &s
		}
	}
	if srcSig == nil || srcSig.Attrs["sources"] != "crtsh,hackertarget" {
		t.Fatalf("sources signal wrong: %+v", srcSig)
	}
	if argv, err := multiflow.BuildReconArgv("subfinder.f4-source-targeted",
		"example.test", srcSig.Attrs, 5); err != nil ||
		!strings.Contains(strings.Join(argv, " "), "-sources crtsh,hackertarget") {
		t.Fatalf("subfinder.f4 argv %v err %v", argv, err)
	}

	// stable: 2 sources + host 200 + no 429 -> stamp;
	// 429 candidate aate hi stamp band.
	mkFacts := func(with429 bool) multiflowFacts {
		store := &discovery.AssetStore{
			Hosts: []discovery.HostAsset{{Name: "api.example.test", Live: true, Status: 200, InScope: true}},
		}
		if with429 {
			store.Candidates = []discovery.CandidateAsset{
				{Class: "rate-limit-429", Value: "429", Host: "api.example.test", InScope: true}}
		}
		return multiflowFacts{
			Inv: discovery.Inventory{Target: "example.test", Endpoints: []discovery.Endpoint{
				{Subdomain: "api.example.test", Method: "GET", Path: "/search",
					URL: "https://api.example.test/search", Params: []string{"q"},
					Source: "katana", Sources: []string{"katana", "gau"}},
			}},
			Store: store,
		}
	}
	stable := false
	for _, sig := range multiflowScanSignals(mkFacts(false)) {
		if sig.Kind == "endpoint.selected" && sig.Attrs["stable"] == "true" &&
			sig.Attrs["stable_evidence"] != "" {
			stable = true
		}
	}
	if !stable {
		t.Fatalf("stable verdict not stamped on 2-source + 200 + no-429")
	}
	for _, sig := range multiflowScanSignals(mkFacts(true)) {
		if sig.Attrs["stable"] == "true" {
			t.Fatalf("stable stamped despite 429 candidate: %+v", sig)
		}
	}

	// import_file: staged-manifest kind arjun-import,
	// hash-verified; execution guard scope check karta hai.
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "staged"), 0o700); err != nil {
		t.Fatal(err)
	}
	body := []byte("https://api.example.test/search?q=1\nhttps://api.example.test/items?id=2\n")
	if err := os.WriteFile(filepath.Join(dir, "staged", "urls.txt"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	manifest, _ := json.Marshal([]stagedManifestEntry{{
		Kind: "arjun-import", Path: "urls.txt",
		SHA256: hex.EncodeToString(sum[:]), Source: "lab",
	}})
	if err := os.WriteFile(filepath.Join(dir, "staged-manifest.json"), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	sigs, problems := multiflowStagedSignals(dir)
	if len(problems) != 0 || len(sigs) != 1 ||
		sigs[0].Kind != "endpoint.selected" || sigs[0].Attrs["import_file"] == "" {
		t.Fatalf("staged import sigs=%+v problems=%v", sigs, problems)
	}
	job := multiflow.Job{FlowID: "arjun.f3-import-mode", Target: sigs[0].Target, Attrs: sigs[0].Attrs}
	if block := multiflowImportGuard(job, chainScope()); block != "" {
		t.Fatalf("import guard blocked in-scope file: %s", block)
	}
	// Out-of-scope line -> guard refuses (arjun -i har line probe karega).
	oos := filepath.Join(dir, "oos.txt")
	if err := os.WriteFile(oos, []byte("https://evil.other.test/x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	job.Attrs = map[string]string{"import_file": oos}
	if block := multiflowImportGuard(job, chainScope()); !strings.Contains(block, "out of scope") {
		t.Fatalf("import guard OOS block = %q", block)
	}

	// session header: live own session, host-filtered;
	// dusre target ki session kabhi nahi, ledger redacted.
	sessions := []core.Session{
		{Role: "test-a", Target: "other.test", Cookie: "sid=wrong",
			Cookies: []core.SessionCookie{{Name: "sid", Value: "wrong", Domain: "other.test"}}},
		{Role: "test-b", Target: "example.test", Cookie: "sid=own",
			Cookies: []core.SessionCookie{{Name: "sid", Value: "own", Domain: "example.test"}}},
	}
	hjob := multiflow.Job{FlowID: "nuclei.f5-authenticated-shard",
		Target: "api.example.test",
		Attrs:  map[string]string{"url": "https://api.example.test/"}}
	hdr := multiflowSessionHeaderValue(hjob, sessions, chainScope())
	if hdr != "Cookie: sid=own" {
		t.Fatalf("session header = %q, want own session only", hdr)
	}
	redacted := multiflowRedactArgv([]string{"nuclei", "-H", hdr})
	if strings.Contains(strings.Join(redacted, " "), "own") {
		t.Fatalf("ledger argv leaks session header: %v", redacted)
	}
	if got := multiflowSessionHeaderValue(hjob, sessions[:1], chainScope()); got != "" {
		t.Fatalf("other-target session leaked: %q", got)
	}
}

// TestChain2WorklistRecount: chain dobara, is baar har ran
// job ka argv asal builder + provision stamp se build hota
// hai (pilot chhod ke), aur ffuf/arjun wordlist hops bhi
// chain me judte hain. Distinct hop/flow ginati assert.
func TestChain2WorklistRecount(t *testing.T) {
	chain2ProvisionFixture(t)
	t.Setenv("SHIKARI_SUBFINDER_SOURCES", "crtsh")
	outputs := map[string]string{
		"subfinder.passive-union":      `{"host":"api.example.test","source":"crtsh"}`,
		"subfinder.f4-source-targeted": `{"host":"api.example.test","source":"crtsh"}`,
		"dnsx.resolve-gate":            `{"host":"api.example.test","a":["93.184.216.34"],"cname":["api.cdn.example.test"],"status_code":"NOERROR"}`,
		"dnsx.cname-takeover-map":      `{"host":"api.example.test","cname":["api.cdn.example.test"],"status_code":"NOERROR"}`,
		"httpx.live-fingerprint":       `{"url":"https://api.example.test","input":"api.example.test","host":"93.184.216.34","status_code":200,"title":"Home","tech":["WordPress"]}`,
		"nuclei.tech-shard":            `{"template-id":"wordpress-detect","matched-at":"https://api.example.test/","info":{"severity":"info"}}`,
		"nuclei.exposure-shard":        `{"template-id":"wordpress-detect","matched-at":"https://api.example.test/","info":{"severity":"info"}}`,
		"ffuf.content-precision":       "{\n \"results\": [{\"url\":\"https://api.example.test/admin/\",\"status\":301,\"length\":0}]}\n",
		"katana.standard-unauth":       "{\"endpoint\":\"https://api.example.test/search?q=1\"}",
		"arjun.hidden-params":          `{"https://api.example.test/search":["debug"]}`,
		"arjun.fb1-ranked-get-flow":    `{"https://api.example.test/search":["debug"]}`,
		"dalfox.reflected-ranked":      `[{"data":"https://api.example.test/?q=POC","type":"reflected"}]`,
	}
	wl := multiflow.New(multiflow.AllVariants(), multiflow.Options{Approved: map[string]bool{
		"approve:payloads": true, "approve:portscan": true,
		"approve:exploit": true, "approve:bruteforce": true,
	}})
	seed := multiflowReconSignals(multiflowFacts{
		Inv: discovery.Inventory{Target: "example.test"}})
	wl.Seed(append(seed, multiflow.Signal{
		Kind: "endpoint.reflecting", Target: "https://api.example.test/?q=1",
		Attrs: map[string]string{"url": "https://api.example.test/?q=1", "param": "q"},
	})...)
	argvBuilt := map[string]bool{}
	wl.Run(func(job multiflow.Job) multiflow.Result {
		// Asal execution stamp + argv build har job par:
		// provision-missing ya argv-gap wala job ran nahi
		// ginna chahiye.
		j := job
		if j.Attrs == nil {
			j.Attrs = map[string]string{}
		} else {
			cp := map[string]string{}
			for k, v := range j.Attrs {
				cp[k] = v
			}
			j.Attrs = cp
		}
		if j.Attrs["output_file"] == "" {
			j.Attrs["output_file"] = "/tmp/chain2-out.json"
		}
		if block := multiflowProvisionStamp(&j); block != "" {
			return multiflow.Result{BlockedReason: block}
		}
		category := multiflowVariantCategory(j.FlowID,
			multiflow.PilotVariants(), multiflow.ReconVariants(), multiflow.ScanVariants())
		var err error
		switch category {
		case "recon":
			_, err = multiflow.BuildReconArgv(j.FlowID, j.Target, j.Attrs, 5)
		case "scan":
			_, err = multiflow.BuildScanArgv(j.FlowID, j.Target, j.Attrs, 5)
		}
		if err != nil {
			return multiflow.Result{BlockedReason: "argv-gap:" + err.Error()}
		}
		if category != "pilot" {
			argvBuilt[j.FlowID] = true
		}
		if job.FlowID == "naabu.top100-sweep" {
			return multiflow.Result{Signals: multiflowResultSignals(job,
				[]discovery.PortResult{
					{Host: job.Target, Port: 443, Service: "https"},
					{Host: job.Target, Port: 27017, Service: "mongodb"},
				})}
		}
		out, ok := outputs[job.FlowID]
		if !ok {
			return multiflow.Result{}
		}
		parsed, perr := multiflowParseToolOutput(job, []byte(out), chainScope())
		if perr != nil {
			return multiflow.Result{Err: perr}
		}
		sigs := append(parsed.Signals,
			multiflowParseLane3Output(job, []byte(out), chainScope(), nil)...)
		return multiflow.Result{Signals: sigs}
	})
	ran := map[string]multiflow.Record{}
	for _, r := range wl.Records() {
		if r.State == multiflow.StateRan {
			if _, dup := ran[r.Job.FlowID]; !dup {
				ran[r.Job.FlowID] = r
			}
		}
	}
	// Pichhle 14 hop + naye wordlist/template/source hops.
	want := []string{
		"subfinder.passive-union", "subfinder.f4-source-targeted",
		"dnsx.resolve-gate", "httpx.live-fingerprint",
		"dnsx.cname-takeover-map", "nuclei.tech-shard",
		"nuclei.exposure-shard", "nuclei.f6-reconfirm-single-template",
		"ffuf.content-precision", "ffuf.f3-recursive",
		"katana.standard-unauth", "arjun.fb1-ranked-get-flow",
		"nuclei.dast-fuzz", "naabu.top100-sweep",
		"httpx.f2-non-standard-web-ports", "nmap.exact-port-version",
		"dalfox.reflected-ranked", "dalfox.dom-verify",
	}
	for _, flow := range want {
		if _, ok := ran[flow]; !ok {
			t.Fatalf("chain hop %s never ran; ran=%v", flow, keysOf(ran))
		}
	}
	if len(ran) < len(want) {
		t.Fatalf("distinct ran flows = %d, want >= %d", len(ran), len(want))
	}
	// Har ran non-pilot flow ka argv asal me build hua tha.
	for flow := range ran {
		if flow == "naabu.top100-sweep" || strings.HasPrefix(flow, "nmap.") {
			continue
		}
		if !argvBuilt[flow] {
			t.Fatalf("ran flow %s bina argv build ke ginna gaya", flow)
		}
	}
	// Parent linkage naye hops par.
	parentFlow := func(flow string) string {
		pid := ran[flow].Job.ParentJobID
		for _, r := range wl.Records() {
			if r.Job.ID() == pid {
				return r.Job.FlowID
			}
		}
		return ""
	}
	if got := parentFlow("ffuf.f3-recursive"); got != "ffuf.content-precision" {
		t.Fatalf("ffuf.f3 parent=%q, want ffuf.content-precision", got)
	}
	if got := parentFlow("nuclei.f6-reconfirm-single-template"); got != "nuclei.tech-shard" &&
		got != "nuclei.exposure-shard" {
		t.Fatalf("nuclei.f6 parent=%q, want a nuclei shard", got)
	}
	t.Logf("chain2 distinct ran flows=%d argv-built=%d records=%d",
		len(ran), len(argvBuilt), len(wl.Records()))
}
