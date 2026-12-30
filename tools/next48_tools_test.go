package tools

// NEXT48 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, 46 seed row + built argv ek-ek dobara audit,
// title-guess/census-gaming 0, external ran 28/152
// fake se nahi). Fix classes jo specific count nahi
// badhate, pichle rounds se alag shape:
//  1. Argv secret round-5 (api-token/id-token/jwt/
//     otp/mfa-code/basic-auth/credentials/service-
//     account-key) + cookie bare value + header
//     x-auth/x-token/x-apikey.
//  2. Argv budget agla roop: --max-rps/rate-per-
//     second, requests-per-minute, write/handshake/
//     total/operation timeout, parallel-max/
//     concurrency-limit/jobs/pool-size, max-pages/
//     max-urls expansion, glued samet.
//  3. Parser secret round-6 (sid/session_id/
//     connect_sid/verification_code assignment +
//     quoted, encoded otp%3D/auth%3A) + host/json
//     wrapper assets/targets/links + host scheme-
//     relative/bracket + port pipe/space-tcp/ulta-tcp.
//  4. Catalog round-11: repo owner underscore,
//     repo/version/commit/entry/platform trim-
//     mismatch (validation trimmed, stored raw).
//  5. Registry runtime parity agla roop: control-
//     char splice, manual_reason non-manual,
//     taskCard auto,
//     secret+raw, superseded-self, id suffix shape
//     flowShapeGap me; title-empty + unregistered
//     builder/parser select-side (probe sab select
//     clean the).

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext48CensusSach(t *testing.T) {
	generic := map[string]bool{"host.live": true, "scope.root": true,
		"host.resolved": true, "host.candidate": true,
		"endpoint.selected": true, "url.corpus": true, "port.open": true}
	seedRow := regexp.MustCompile(`\.(f\d|fb\d)-`)
	rows, toolsSeen := 0, map[string]bool{}
	specific := map[string]bool{}
	for _, set := range SeedFlowRegistry().Sets {
		for _, f := range set.Flows {
			if !seedRow.MatchString(f.ID) {
				continue
			}
			rows++
			toolsSeen[set.Tool] = true
			for _, sig := range f.Preconditions.Signals {
				if !generic[sig] {
					specific[set.Tool] = true
				}
			}
		}
	}
	if rows != 406 || len(toolsSeen) != 152 || len(specific) != 145 {
		t.Fatalf("rows=%d tools=%d specific=%d, want 406/152/145 (move 0 sach)",
			rows, len(toolsSeen), len(specific))
	}
	var genericOnly []string
	for tool := range toolsSeen {
		if !specific[tool] {
			genericOnly = append(genericOnly, tool)
		}
	}
	sort.Strings(genericOnly)
	want := []string{"pdtm",
		"traceroute", "unew",
		"urlcrazy", "uro", "wget",
		"whois"}
	if strings.Join(genericOnly, ",") != strings.Join(want, ",") {
		t.Fatalf("generic-only=%v, want exact %v", genericOnly, want)
	}
	if c := CensusSeededFlows(); c.OfflineBudget != 78 || c.Auto != 274 ||
		c.Approve != 132 || c.Manual != 37 {
		t.Fatalf("census offline=%d auto=%d approve=%d manual=%d, want 78/274/132/37 (NEXT116 massdns conversion)",
			c.OfflineBudget, c.Auto, c.Approve, c.Manual)
	}
	cov := CountFlowArgvCoverage(SeedFlowRegistry(), fullFlowArgvInput())
	if cov.Built != 392 {
		t.Fatalf("built=%d gaps=%v, want 392 (NEXT116 massdns built) exact (pin flip 0)", cov.Built, cov.Gaps)
	}
	a := AuditFlowParsers(SeedFlowRegistry())
	if a.FlowsTotal != 443 || a.ToolsTotal != 152 || a.ParserBound != 406 {
		t.Fatalf("audit seed=%+v, want 443/152/405 pin flip 0", a)
	}
}

func next48Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext48ArgvSecretRound5(t *testing.T) {
	auto := next48Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, argv := range [][]string{
		{"httpx", "--api-token", "SECRETVAL", "-u", "https://lab.example.test/"},
		{"httpx", "--id-token", "SECRETVAL", "-u", "https://lab.example.test/"},
		{"httpx", "--jwt", "SECRETVAL", "-u", "https://lab.example.test/"},
		{"httpx", "--otp", "123456", "-u", "https://lab.example.test/"},
		{"httpx", "--mfa-code", "123456", "-u", "https://lab.example.test/"},
		{"httpx", "--basic-auth", "SECRETVAL", "-u", "https://lab.example.test/"},
		{"httpx", "--credentials", "SECRETVAL", "-u", "https://lab.example.test/"},
		{"httpx", "--service-account-key", "SECRETVAL", "-u", "https://lab.example.test/"},
		{"httpx", "--cookie", "SECRETVAL", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Auth: SECRETVAL", "https://lab.example.test/"},
		{"curl", "-H", "X-Token: SECRETVAL", "https://lab.example.test/"},
		{"curl", "-H", "X-ApiKey: SECRETVAL", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--api-token", "env:API_TOKEN", "-u", "https://lab.example.test/"},
		{"httpx", "--cookie", "staged/cookies.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}

func TestNext48ArgvBudgetRound(t *testing.T) {
	auto := next48Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100) // rate 5/s, timeout 260, maxreq 1000
	scope := []string{"example.test"}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--max-rps", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "-max-rps999999"},
		{"httpx", "-u", "https://lab.example.test/", "--rate-per-second", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--requests-per-minute", "999999"},
		{"curl", "--write-timeout", "999999", "https://lab.example.test/"},
		{"curl", "--handshake-timeout", "999999", "https://lab.example.test/"},
		{"curl", "--total-timeout", "999999", "https://lab.example.test/"},
		{"curl", "--operation-timeout", "999999", "https://lab.example.test/"},
		{"curl", "--parallel-max", "999", "https://lab.example.test/"},
		{"httpx", "-u", "https://lab.example.test/", "--concurrency-limit", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--jobs", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--pool-size", "999"},
		{"katana", "-u", "https://lab.example.test/", "--max-pages", "999999"},
		{"katana", "-u", "https://lab.example.test/", "--max-urls", "999999"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--max-rps", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--requests-per-minute", "300"},
		{"curl", "--write-timeout", "10", "https://lab.example.test/"},
		{"curl", "--parallel-max", "2", "https://lab.example.test/"},
		{"katana", "-u", "https://lab.example.test/", "--max-pages", "100"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx",
		[]string{"httpx", "--max-rps", "999999",
			"--requests-per-minute", "999999",
			"--parallel-max999", "--max-pages", "999999",
			"--write-timeout999999"}, b)
	if strings.Join(rw, " ") !=
		"httpx --max-rps 5 --requests-per-minute 300 --parallel-max5 --max-pages 1000 --write-timeout260" {
		t.Errorf("rewrite budget=%q, want rate/minute/par/pages/timeout clamp", rw)
	}
}

func TestNext48ParserSecretDataLoss(t *testing.T) {
	sec := next48Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{
		"sid=MARKERVAL", "session_id=MARKERVAL",
		"connect_sid=MARKERVAL", "verification_code=MARKERVAL",
		`"sid":"MARKERVAL"`, `"session_id":"MARKERVAL"`,
		"otp%3DMARKERVAL", "auth%3AMARKERVAL",
	} {
		raw := `{"url":"https://a.example.test/x","title":` +
			fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 ||
			strings.Contains(r.Records[0].Fields["class"], "MARKERVAL") {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	host := next48Auto()
	host.Parser = "parseHostLines"
	for raw, want := range map[string]int{
		`{"assets":["a.example.test","b.example.test"]}`:  2,
		`{"targets":["a.example.test","b.example.test"]}`: 2,
		"//a.example.test/x":                              1,
		"[a.example.test]":                                1,
		"1.2.3.0/24":                                      0, // CIDR network host nahi, guess nahi
		"a.example.test:443":                              1,
	} {
		if r := ParseFlowOutput("subfinder", host, raw); len(r.Records) != want {
			t.Errorf("host raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	jf := next48Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"assets":["a.example.test"]}`:              1,
		`{"targets":["https://a.example.test/x"]}`:   1,
		`{"links":["https://a.example.test/x"]}`:     1,
		`{"endpoints":["https://a.example.test/x"]}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	port := next48Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test|443":                1,
		"a.example.test 443/tcp open https": 1,
		"443/tcp open https a.example.test": 1,
		"a.example.test:443":                1,
		"443/tcp open":                      0, // bina host guess nahi
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}

func TestNext48CatalogRound11(t *testing.T) {
	sha := strings.Repeat("a", 40)
	for i, tc := range []string{
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a_b/c","asset":"x.zip","version":"v1.2.3"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":" a/b ","asset":"x.zip","version":"v1.2.3"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":" v1.2.3 "}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"git","package":"https://github.com/a/b.git","commit":" ` + sha + ` ","entry":"x.py"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"git","package":"https://github.com/a/b.git","commit":"` + sha + `","entry":" x.py"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"apt","package":"x","platforms":[" linux/amd64"]}]}`,
	} {
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("bad catalog case %d load ho gaya, want named reject", i)
		}
	}
	for i, tc := range []string{
		// Repo naam me underscore sach hai, owner me nahi.
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b_c","asset":"x.zip","version":"v1.2.3"}]}`,
		// Go module path uppercase sach hai (embedded 14).
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"go","package":"github.com/A/B@v1.2.3"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"apt","package":"x","platforms":["linux/amd64"]}]}`,
	} {
		if _, err := parseCatalog([]byte(tc)); err != nil {
			t.Errorf("sach catalog case %d err=%v, want pass", i, err)
		}
	}
	if cat, err := DefaultCatalog(); err != nil || len(cat.Tools) != 152 {
		t.Fatalf("embedded catalog err=%v tools=%v, want 152 strict-clean", err, cat)
	}
}

func TestNext48RegistryRuntimeParity(t *testing.T) {
	mk := func(mut func(*ToolFlow)) *FlowRegistry {
		f := ToolFlow{ID: "httpx.f1", Title: "t", Phase: "hunt", Gate: "auto",
			ArgvBuilder: "httpx.liveProbe", Parser: "parseHttpxJSON",
			Consumer:      "evidence",
			Preconditions: FlowPreconditions{Signals: []string{"host.live"}}}
		mut(&f)
		return &FlowRegistry{Sets: []ToolFlowSet{{Tool: "httpx", Flows: []ToolFlow{f}}}}
	}
	cases := []struct {
		mut func(*ToolFlow)
	}{
		{func(f *ToolFlow) { f.Title = "" }},
		{func(f *ToolFlow) { f.Title = "a\nb" }},
		// Duplicate precondition isme nahi: NEXT38
		// runtime dedup-score + validator reject
		// dono pin hain, waisa rakha.
		{func(f *ToolFlow) { f.ManualReason = "superseded:x" }},
		{func(f *ToolFlow) { f.ArgvBuilder = "manual.taskCard" }},
		{func(f *ToolFlow) { f.ArgvBuilder = "httpx.nope" }},
		{func(f *ToolFlow) { f.Parser = "parseNope" }},
		{func(f *ToolFlow) {
			f.Evidence.SecretHandling = "hash-only"
			f.Evidence.Record = "raw"
		}},
		{func(f *ToolFlow) { f.SupersededBy = "httpx.f1" }},
		{func(f *ToolFlow) { f.ID = "httpx.bad id" }},
	}
	for i, tc := range cases {
		if err := ValidateFlowRegistry(mk(tc.mut), nil); err == nil {
			t.Errorf("bad flow case %d validate clean, want named reject", i)
		}
		dec := SelectFlows(mk(tc.mut), FlowSignals{"host.live": 1},
			SelectOptions{})
		if len(dec) != 1 || dec[0].Selected {
			t.Errorf("select bad case %d=%+v, want named blocked (runtime parity)", i, dec)
		}
	}
	// Seed sach pass.
	cat, err := DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	catalog := map[string]bool{}
	for _, tool := range cat.Tools {
		catalog[tool.Name] = true
	}
	if err := ValidateFlowRegistry(SeedFlowRegistry(), catalog); err != nil {
		t.Errorf("seed registry err=%v, want pass", err)
	}
}
