package multiflow

import (
	"strings"
	"testing"
)

// The seeded distinct count: flowrouting.go 11 + seed_laneA 5 +
// seed_laneBD 10 = 26, gates copied from the seed rows.
func TestScanVariantsDistinctAndGates(t *testing.T) {
	wantGate := map[string]string{
		"ffuf.content-precision": "", "ffuf.param-fuzz": "approve:payloads",
		"ffuf.vhost": "", "ffuf.f2-extension-pass": "", "ffuf.f3-recursive": "",
		"arjun.hidden-params": "approve:payloads", "arjun.json-body-params": "approve:payloads",
		"arjun.f3-import-mode": "approve:payloads", "arjun.f4-passive": "",
		"arjun.f5-stable": "approve:payloads", "arjun.fb1-ranked-get-flow": "approve:payloads",
		"arjun.fb2-post-json-flow": "approve:payloads", "arjun.fb3-authenticated-flow": "approve:payloads",
		"arjun.fb4-chunk-retry-flow": "approve:payloads",
		"nuclei.tech-shard":          "", "nuclei.exposure-shard": "",
		"nuclei.dast-fuzz": "approve:payloads", "nuclei.f4-oast-shard": "approve:payloads",
		"nuclei.f5-authenticated-shard": "", "nuclei.f6-reconfirm-single-template": "",
		"dalfox.reflected-ranked": "approve:payloads", "dalfox.blind-oast": "approve:payloads",
		"dalfox.dom-verify": "approve:payloads", "dalfox.f2-raw-request-authenticated-flow": "approve:payloads",
		"dalfox.f3-stored-flow": "approve:exploit", "dalfox.f6-waf-evasion-flow": "approve:payloads",
	}
	variants := ScanVariants()
	if len(variants) != 26 {
		t.Fatalf("ScanVariants = %d, want 26 distinct seeded flows", len(variants))
	}
	perTool := map[string]int{}
	seen := map[string]bool{}
	for _, v := range variants {
		if seen[v.FlowID] {
			t.Fatalf("duplicate FlowID %s", v.FlowID)
		}
		seen[v.FlowID] = true
		perTool[v.Tool]++
		gate, ok := wantGate[v.FlowID]
		if !ok {
			t.Fatalf("unexpected flow %s (not in seed count)", v.FlowID)
		}
		if v.Gate != gate {
			t.Fatalf("%s gate = %q, want seed gate %q", v.FlowID, v.Gate, gate)
		}
		if len(v.TriggerKinds) == 0 || len(v.Produces) == 0 || v.ArgvShape == "" {
			t.Fatalf("%s incomplete variant row: %+v", v.FlowID, v)
		}
		if !strings.HasPrefix(v.FlowID, v.Tool+".") {
			t.Fatalf("%s tool mismatch %s", v.FlowID, v.Tool)
		}
	}
	wantTool := map[string]int{"ffuf": 5, "arjun": 9, "nuclei": 6, "dalfox": 6}
	for tool, n := range wantTool {
		if perTool[tool] != n {
			t.Fatalf("%s variants = %d, want %d", tool, perTool[tool], n)
		}
	}
	// Stored write is exploit-adjacent: never auto, and the
	// payloads approval must not cover it (checked in the
	// worklist test below too).
	for _, v := range variants {
		if v.FlowID == "dalfox.f3-stored-flow" && v.Gate != "approve:exploit" {
			t.Fatalf("stored flow gate downgraded: %q", v.Gate)
		}
	}
}

func scanFixtureAttrs() map[string]string {
	return map[string]string{
		"url": "https://example.com/search?q=1", "base_url": "https://example.com",
		"host": "example.com", "domain": "example.com",
		"wordlist": "/wl/words.txt", "extensions": ".php,.html",
		"param": "q", "params": "q,page",
		"template": "/templates/shard", "tech": "php,wordpress",
		"oast_url": "https://oast.example/cb", "oast_server": "oast.example",
		"header": "Cookie: session=own", "output_file": "/tmp/arjun.json",
		"import_file": "/tmp/urls.txt", "data": "comment=shikari",
		"chunk_size": "10",
	}
}

// Every one of the 26 variants builds a distinct argv from the
// same input fixture -- no two shapes collapse.
func TestScanArgvDistinctAll26(t *testing.T) {
	seen := map[string]string{}
	for _, v := range ScanVariants() {
		argv, err := BuildScanArgv(v.FlowID, "example.com", scanFixtureAttrs(), 5)
		if err != nil {
			t.Fatalf("%s: %v", v.FlowID, err)
		}
		if argv[0] != v.Tool {
			t.Fatalf("%s argv tool = %s", v.FlowID, argv[0])
		}
		joined := strings.Join(argv, "\x00")
		if prev, dup := seen[joined]; dup {
			t.Fatalf("%s argv identical to %s: %v", v.FlowID, prev, argv)
		}
		seen[joined] = v.FlowID
	}
	if len(seen) != 26 {
		t.Fatalf("distinct argv = %d, want 26", len(seen))
	}
}

func TestScanArgvShapesAndRateCaps(t *testing.T) {
	attrs := scanFixtureAttrs()
	mustContain := map[string][]string{
		"ffuf.content-precision":                   {"https://example.com/FUZZ", "-ac", "-rate", "5"},
		"ffuf.f2-extension-pass":                   {"-e", ".php,.html"},
		"ffuf.f3-recursive":                        {"-recursion", "-recursion-depth", "2"},
		"ffuf.vhost":                               {"Host: FUZZ.example.com"},
		"ffuf.param-fuzz":                          {"q=FUZZ"},
		"arjun.hidden-params":                      {"-u", "--rate-limit", "5", "--disable-redirects"},
		"arjun.json-body-params":                   {"-m", "JSON"},
		"arjun.f3-import-mode":                     {"-i", "/tmp/urls.txt"},
		"arjun.f5-stable":                          {"--stable"},
		"arjun.fb1-ranked-get-flow":                {"-m", "GET", "--include", "q,page"},
		"arjun.fb2-post-json-flow":                 {"-m", "POST"},
		"arjun.fb3-authenticated-flow":             {"--headers", "Cookie: session=own"},
		"arjun.fb4-chunk-retry-flow":               {"--chunk-size", "10"},
		"nuclei.tech-shard":                        {"-tags", "php,wordpress", "-etags", "intrusive,dos,fuzz,bruteforce,default-login", "-no-interactsh"},
		"nuclei.exposure-shard":                    {"-severity", "info,low,medium", "-etags"},
		"nuclei.dast-fuzz":                         {"-dast", "-rate-limit", "2"},
		"nuclei.f4-oast-shard":                     {"-interactsh-server", "oast.example"},
		"nuclei.f5-authenticated-shard":            {"-H", "Cookie: session=own", "-etags"},
		"dalfox.reflected-ranked":                  {"--context-aware", "--skip-discovery", "-p", "q", "--delay", "200"},
		"dalfox.blind-oast":                        {"-b", "https://oast.example/cb"},
		"dalfox.dom-verify":                        {"--only-poc", "r"},
		"dalfox.f2-raw-request-authenticated-flow": {"-H", "Cookie: session=own"},
		"dalfox.f3-stored-flow":                    {"--data", "comment=shikari"},
		"dalfox.f6-waf-evasion-flow":               {"--waf-evasion"},
	}
	for flow, wants := range mustContain {
		// Rate 100 must clamp: scan cap 5, DAST cap 2.
		argv, err := BuildScanArgv(flow, "example.com", attrs, 100)
		if err != nil {
			t.Fatalf("%s: %v", flow, err)
		}
		joined := strings.Join(argv, " ")
		for _, w := range wants {
			if !strings.Contains(joined, w) {
				t.Fatalf("%s argv %q missing %q", flow, joined, w)
			}
		}
		if strings.Contains(joined, "100") && flow != "arjun.fb4-chunk-retry-flow" {
			t.Fatalf("%s rate not capped: %q", flow, joined)
		}
	}
	// DAST keeps fuzz templates (no -etags); auto shards exclude.
	dast, _ := BuildScanArgv("nuclei.dast-fuzz", "example.com", attrs, 5)
	if strings.Contains(strings.Join(dast, " "), "-etags") {
		t.Fatalf("dast argv must not exclude fuzz tags: %v", dast)
	}
	// OAST shard must not carry -no-interactsh.
	oast, _ := BuildScanArgv("nuclei.f4-oast-shard", "example.com", attrs, 5)
	if strings.Contains(strings.Join(oast, " "), "-no-interactsh") {
		t.Fatalf("oast argv disables interactsh: %v", oast)
	}
	// DOM verify keeps headless; reflected skips it.
	dom, _ := BuildScanArgv("dalfox.dom-verify", "example.com", attrs, 5)
	if strings.Contains(strings.Join(dom, " "), "--skip-headless") {
		t.Fatalf("dom-verify must not skip headless: %v", dom)
	}
	// rate<=0 derives safest rate, never fastest.
	slow, _ := BuildScanArgv("ffuf.content-precision", "example.com", attrs, 0)
	if !strings.Contains(strings.Join(slow, " "), "-rate 1") {
		t.Fatalf("rate 0 must derive 1: %v", slow)
	}
}

// Missing input is a named gap, invalid input fails closed --
// never a fake argv.
func TestScanArgvGapsFailClosed(t *testing.T) {
	cases := []struct {
		flow, target string
		attrs        map[string]string
		wantErr      string
	}{
		{"ffuf.content-precision", "example.com", map[string]string{"base_url": "https://example.com"}, "missing-input:ffuf.content-precision needs wordlist"},
		{"ffuf.f2-extension-pass", "example.com", map[string]string{"base_url": "https://example.com", "wordlist": "/wl"}, "needs extensions"},
		{"ffuf.param-fuzz", "example.com", map[string]string{"url": "https://example.com/?q=1", "wordlist": "/wl"}, "needs param"},
		{"arjun.hidden-params", "example.com", map[string]string{"url": "https://example.com/"}, "needs output_file"},
		{"arjun.f3-import-mode", "example.com", map[string]string{"output_file": "/tmp/o"}, "needs import_file"},
		{"arjun.fb3-authenticated-flow", "example.com", map[string]string{"url": "https://example.com/", "output_file": "/tmp/o"}, "needs header"},
		{"nuclei.tech-shard", "example.com", map[string]string{"url": "https://example.com", "template": "/t"}, "needs tags"},
		{"nuclei.exposure-shard", "example.com", map[string]string{"url": "https://example.com"}, "needs template"},
		{"nuclei.f4-oast-shard", "example.com", map[string]string{"url": "https://example.com", "template": "/t"}, "needs oast_server"},
		{"dalfox.blind-oast", "example.com", map[string]string{"url": "https://example.com/"}, "needs oast_url"},
		{"dalfox.f3-stored-flow", "example.com", map[string]string{"url": "https://example.com/"}, "needs data"},
		{"dalfox.reflected-ranked", "example.com", map[string]string{"url": "https://example.com/?q=1"}, "needs param"},
		// Host alone is not a URL: no guessed scheme.
		{"nuclei.exposure-shard", "example.com", map[string]string{"template": "/t"}, "needs url"},
		// Flag-shaped / shell-shaped inputs rejected.
		{"ffuf.content-precision", "example.com", map[string]string{"base_url": "https://example.com", "wordlist": "-oProxy"}, "invalid-input"},
		{"dalfox.reflected-ranked", "example.com", map[string]string{"url": "https://example.com/?q=1", "param": "q;id"}, "invalid-input"},
		{"arjun.fb3-authenticated-flow", "example.com", map[string]string{"url": "https://example.com/", "output_file": "/tmp/o", "header": "Cookie: a\r\nX-Evil: 1"}, "invalid-input"},
		{"nuclei.exposure-shard", "example.com", map[string]string{"url": "https://user:pass@example.com", "template": "/t"}, "invalid-input"},
		{"nuclei.exposure-shard", "example.com", map[string]string{"url": "ftp://example.com", "template": "/t"}, "invalid-input"},
		{"dalfox.f3-stored-flow", "example.com", map[string]string{"url": "https://example.com/", "data": "noequals"}, "invalid-input"},
		{"arjun.fb4-chunk-retry-flow", "example.com", map[string]string{"url": "https://example.com/", "output_file": "/tmp/o", "chunk_size": "0"}, "invalid-input"},
		{"ffuf.unknown", "example.com", scanFixtureAttrs(), "unknown scan variant"},
	}
	for _, tc := range cases {
		argv, err := BuildScanArgv(tc.flow, tc.target, tc.attrs, 5)
		if err == nil {
			t.Fatalf("%s attrs %v must error, got %v", tc.flow, tc.attrs, argv)
		}
		if !strings.Contains(err.Error(), tc.wantErr) {
			t.Fatalf("%s error %q, want containing %q", tc.flow, err, tc.wantErr)
		}
		if argv != nil {
			t.Fatalf("%s gap must return no argv, got %v", tc.flow, argv)
		}
	}
}

func scanFixtureSignals() []Signal {
	return []Signal{
		{Kind: "host.live", Target: "example.com", Attrs: map[string]string{
			"live": "true", "tech": "php,wordpress", "extensions": ".php",
			"vhost": "candidate", "oast": "ready", "session": "own",
			"url": "https://example.com", "base_url": "https://example.com"}},
		{Kind: "endpoint.selected", Target: "https://example.com/a", Attrs: map[string]string{
			"url": "https://example.com/a", "method": "GET", "ranked": "true",
			"auth": "true", "passive": "true", "chunk": "large",
			"recursive": "true", "params": "q,page"}},
		{Kind: "endpoint.param:any", Target: "https://example.com/b", Attrs: map[string]string{
			"url": "https://example.com/b?q=1", "param": "q"}},
		{Kind: "surface.api", Target: "https://example.com/api/x", Attrs: map[string]string{
			"url": "https://example.com/api/x", "method": "POST",
			"method_class": "write", "json": "true"}},
		{Kind: "endpoint.stored-surface", Target: "https://example.com/c", Attrs: map[string]string{
			"url": "https://example.com/c", "oast": "ready", "data": "comment=x"}},
		{Kind: "endpoint.reflecting", Target: "https://example.com/d", Attrs: map[string]string{
			"url": "https://example.com/d?q=1", "param": "q",
			"session": "own", "waf": "true"}},
		{Kind: "candidate:xss", Target: "https://example.com/e", Attrs: map[string]string{
			"url": "https://example.com/e?q=1"}},
		{Kind: "candidate:template-match", Target: "https://example.com/f", Attrs: map[string]string{
			"url": "https://example.com/f", "template": "/t/one.yaml"}},
	}
}

// Observe hisaab: 24 jobs from the fixture signals (import and
// stable variants correctly never trigger -- producer-missing
// attrs), auto observed, payloads/exploit blocked by name.
// Payloads approval alone never unblocks the stored exploit.
func TestScanObserveHisaabAndGates(t *testing.T) {
	runner := func(Job) Result {
		t.Fatal("observe mode must not call the runner")
		return Result{}
	}
	wl := New(ScanVariants(), Options{Observe: true, Budget: 1000})
	wl.Seed(scanFixtureSignals()...)
	recs := wl.Run(runner)
	if len(recs) != 24 {
		t.Fatalf("records = %d, want 24 (26 variants - import - stable)", len(recs))
	}
	sum := wl.Summary()
	if sum[StateObserved] != 9 || sum[StateBlocked] != 15 {
		t.Fatalf("observe hisaab = %v, want 9 observed / 15 blocked", sum)
	}
	blocked := map[string]string{}
	for _, r := range recs {
		if r.State == StateBlocked {
			blocked[r.Job.FlowID] = r.Reason
		}
		if r.Job.FlowID == "arjun.f3-import-mode" || r.Job.FlowID == "arjun.f5-stable" {
			t.Fatalf("%s triggered without its producer fact", r.Job.FlowID)
		}
	}
	if blocked["dalfox.f3-stored-flow"] != "approve-required:approve:exploit" {
		t.Fatalf("stored blocked reason = %q", blocked["dalfox.f3-stored-flow"])
	}
	if blocked["nuclei.dast-fuzz"] != "approve-required:approve:payloads" {
		t.Fatalf("dast blocked reason = %q", blocked["nuclei.dast-fuzz"])
	}

	// Payloads approval: everything payloads-gated observes,
	// ranked arjun supersedes plain hidden-params on the same
	// endpoint, stored exploit STILL blocked.
	wl2 := New(ScanVariants(), Options{
		Observe: true, Budget: 1000,
		Approved: map[string]bool{"approve:payloads": true},
	})
	wl2.Seed(scanFixtureSignals()...)
	wl2.Run(runner)
	sum2 := wl2.Summary()
	if sum2[StateObserved] != 22 || sum2[StateSuperseded] != 1 || sum2[StateBlocked] != 1 {
		t.Fatalf("payloads-approved hisaab = %v, want 22/1/1", sum2)
	}
	for _, r := range wl2.Records() {
		if r.State == StateBlocked && r.Job.FlowID != "dalfox.f3-stored-flow" {
			t.Fatalf("unexpected blocked after payloads approval: %s", r.Job.FlowID)
		}
		if r.State == StateSuperseded && r.Job.FlowID != "arjun.hidden-params" {
			t.Fatalf("unexpected superseded: %s", r.Job.FlowID)
		}
	}

	// Exploit approval is its own explicit grant.
	wl3 := New(ScanVariants(), Options{
		Observe: true, Budget: 1000,
		Approved: map[string]bool{
			"approve:payloads": true, "approve:exploit": true},
	})
	wl3.Seed(scanFixtureSignals()...)
	wl3.Run(runner)
	sum3 := wl3.Summary()
	if sum3[StateObserved] != 23 || sum3[StateSuperseded] != 1 || sum3[StateBlocked] != 0 {
		t.Fatalf("all-approved hisaab = %v, want 23/1/0", sum3)
	}
}

// Same input fingerprint repeats dedup; blocked jobs are
// retryable (recreated, blocked again); a changed fingerprint
// is a new job, not a dedup.
func TestScanDedupRepeatFingerprint(t *testing.T) {
	runner := func(Job) Result { return Result{} }
	wl := New(ScanVariants(), Options{Observe: true, Budget: 1000})
	wl.Seed(scanFixtureSignals()...)
	wl.Run(runner)
	before := len(wl.Records())

	wl.Seed(scanFixtureSignals()...)
	wl.Run(runner)
	// Deduped records are appended at Seed time, blocked at
	// Run time; the repeat hisaab is the full delta.
	recs := wl.Records()[before:]
	counts := map[State]int{}
	for _, r := range recs {
		counts[r.State]++
	}
	// 9 observed jobs dedup on repeat; 15 blocked jobs are
	// retryable and block again by name. Nothing re-observes.
	if counts[StateDeduped] != 9 || counts[StateBlocked] != 15 || counts[StateObserved] != 0 {
		t.Fatalf("repeat hisaab = %v, want 9 deduped / 15 blocked / 0 observed", counts)
	}

	// Changed input (new param set fingerprint) re-triggers.
	changed := Signal{
		Kind: "endpoint.param:any", Target: "https://example.com/b",
		Fingerprint: Fingerprint("https://example.com/b", "param", "id"),
		Attrs:       map[string]string{"url": "https://example.com/b?id=1", "param": "id"},
	}
	wl.Seed(changed)
	recs = wl.Run(runner)
	if len(recs) != 2 {
		t.Fatalf("changed fingerprint records = %d, want 2 (ffuf.param-fuzz + nuclei.dast-fuzz)", len(recs))
	}
	for _, r := range recs {
		if r.State == StateDeduped {
			t.Fatalf("changed input deduped: %s", r.Job.FlowID)
		}
	}
}
