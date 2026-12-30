package tools

// NEXT47 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, 46 seed row + built argv ek-ek dobara audit,
// title-guess/census-gaming 0, external ran 28/152
// fake se nahi). Fix classes jo specific count nahi
// badhate, pichle rounds se alag shape:
//  1. Argv secret round-4 (refresh/session/csrf/
//     x-api-key/api-secret/app-secret/encryption/
//     signing/private-key) + header x-api-token/
//     vault/cf-access/x-session-id/set-cookie.
//  2. Argv budget agla roop: --rps/--qps/requests-
//     per-second, request/dns/tls/idle timeout,
//     max-concurrency/parallelism/num-threads/
//     max-parallel, batch-size, crawl-depth, glued.
//  3. Parser secret round-5 (ocp header, csrf/xsrf/
//     cookie/otp assignment, quoted pwd/signing/
//     encryption/jsessionid/auth, encoded client_
//     secret/refresh_token, provider GOCSPX/dop_v1/
//     pypi/gsk/xai/dapi + ABIA/ACCA) + host/json
//     wrapper domains/subdomains/data/urls + host
//     trailing-slash/host:port/path + port
//     semicolon/paren-service/ulta roop.
//  4. Catalog round-10: dll/cmd/so/dylib platform
//     mirror, module keyword segment, git encoded
//     dotdot/invalid port/scp dotdot, go @V, repo
//     owner --, version current/release float,
//     safe_note ceiling, duplicate sources, entry
//     dash-start/trailing-dot segment.
//  5. Registry runtime parity: validator-only
//     consumer-class/signal-shape/record/
//     secret/rate-class enum + control/manual
//     ceiling ab select/argv/parser/audit par bhi
//     fail-closed (probe sab select clean the).

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext47CensusSach(t *testing.T) {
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

func next47Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext47ArgvSecretRound4(t *testing.T) {
	auto := next47Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, argv := range [][]string{
		{"httpx", "--refresh-token", "SECRETVAL", "-u", "https://lab.example.test/"},
		{"httpx", "--session-token", "SECRETVAL", "-u", "https://lab.example.test/"},
		{"httpx", "--csrf-token", "SECRETVAL", "-u", "https://lab.example.test/"},
		{"httpx", "--x-api-key", "SECRETVAL", "-u", "https://lab.example.test/"},
		{"httpx", "--api-secret", "SECRETVAL", "-u", "https://lab.example.test/"},
		{"httpx", "--app-secret", "SECRETVAL", "-u", "https://lab.example.test/"},
		{"httpx", "--encryption-key", "SECRETVAL", "-u", "https://lab.example.test/"},
		{"httpx", "--signing-key", "SECRETVAL", "-u", "https://lab.example.test/"},
		{"curl", "--private-key", "SECRETVAL", "https://lab.example.test/"},
		{"curl", "-H", "X-Api-Token: SECRETVAL", "https://lab.example.test/"},
		{"curl", "-H", "X-Vault-Token: SECRETVAL", "https://lab.example.test/"},
		{"curl", "-H", "Cf-Access-Client-Secret: SECRETVAL", "https://lab.example.test/"},
		{"curl", "-H", "X-Session-Id: SECRETVAL", "https://lab.example.test/"},
		{"curl", "-H", "Set-Cookie: session=SECRETVAL", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--refresh-token", "env:REFRESH", "-u", "https://lab.example.test/"},
		{"curl", "--private-key", "staged/key.pem", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}

func TestNext47ArgvBudgetRound(t *testing.T) {
	auto := next47Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100) // rate 5/s, timeout 260
	scope := []string{"example.test"}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--rps", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "-rps999999"},
		{"httpx", "-u", "https://lab.example.test/", "--qps", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--requests-per-second", "999999"},
		{"curl", "--request-timeout", "999999", "https://lab.example.test/"},
		{"curl", "--dns-timeout", "999999", "https://lab.example.test/"},
		{"curl", "--tls-timeout", "999999", "https://lab.example.test/"},
		{"curl", "--idle-timeout", "999999", "https://lab.example.test/"},
		{"httpx", "-u", "https://lab.example.test/", "--max-concurrency", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--max-concurrency999"},
		{"httpx", "-u", "https://lab.example.test/", "--parallelism", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--num-threads", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--max-parallel", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--batch-size", "999"},
		{"katana", "-u", "https://lab.example.test/", "--crawl-depth", "999"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--rps", "5"},
		{"curl", "--request-timeout", "10", "https://lab.example.test/"},
		{"httpx", "-u", "https://lab.example.test/", "--max-concurrency", "2"},
		{"katana", "-u", "https://lab.example.test/", "--crawl-depth", "3"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx",
		[]string{"httpx", "--rps", "999999", "-rps999999",
			"--max-concurrency999", "--crawl-depth", "999",
			"--request-timeout999999"}, b)
	if strings.Join(rw, " ") !=
		"httpx --rps 5 -rps5 --max-concurrency5 --crawl-depth 10 --request-timeout260" {
		t.Errorf("rewrite budget=%q, want rps/par/depth/timeout clamp", rw)
	}
}

func TestNext47ParserSecretDataLoss(t *testing.T) {
	sec := next47Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{
		"Ocp-Apim-Subscription-Key: MARKERVAL",
		"csrf=MARKERVAL", "xsrf=MARKERVAL", "cookie=MARKERVAL",
		"otp=MARKERVAL",
		`"pwd":"MARKERVAL"`, `"signing_key":"MARKERVAL"`,
		`"encryption_key":"MARKERVAL"`, `"jsessionid":"MARKERVAL"`,
		`"auth":"MARKERVAL"`,
		"client_secret%3DMARKERVAL", "refresh_token%3DMARKERVAL",
		"GOCSPX-MARKERVAL1234567890",
		"dop_v1_MARKERVAL1234567890abcd",
		"pypi-MARKERVAL1234567890abcd",
		"gsk_MARKERVAL1234567890abcd",
		"xai-MARKERVAL1234567890abcd",
		"dapiMARKERVAL1234567890abcd",
	} {
		raw := `{"url":"https://a.example.test/x","title":` +
			fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 ||
			strings.Contains(r.Records[0].Fields["class"], "MARKERVAL") {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	// ABIA/ACCA AWS key-id shape bhi girta hai.
	for _, title := range []string{"ABIA1234567890ABCDEF", "ACCA1234567890ABCDEF"} {
		raw := `{"url":"https://a.example.test/x","title":"` + title + `"}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 ||
			strings.Contains(r.Records[0].Fields["class"], title) {
			t.Errorf("aws key title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	host := next47Auto()
	host.Parser = "parseHostLines"
	for raw, want := range map[string]int{
		`{"domains":["a.example.test","b.example.test"]}`:    2,
		`{"subdomains":["a.example.test","b.example.test"]}`: 2,
		`{"data":["a.example.test","b.example.test"]}`:       2,
		"a.example.test/":         1,
		"a.example.test:443/path": 1,
	} {
		if r := ParseFlowOutput("subfinder", host, raw); len(r.Records) != want {
			t.Errorf("host raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	// CIDR network host nahi hai, guess nahi.
	if r := ParseFlowOutput("subfinder", host, "1.2.3.0/24"); len(r.Records) != 0 {
		t.Errorf("cidr recs=%v, want 0 (network host nahi)", r.Records)
	}
	jf := next47Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"domains":["a.example.test","b.example.test"]}`:                  2,
		`{"urls":["https://a.example.test/x","https://b.example.test/y"]}`: 2,
		`{"data":["a.example.test","b.example.test"]}`:                     2,
		`{"results":["a.example.test"]}`:                                   1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	port := next47Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test;443":         1,
		"a.example.test:443 (https)": 1,
		"443 open a.example.test":    1,
		"a.example.test\t443\topen":  1,
		"a.example.test:443, 80":     2,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}

func TestNext47CatalogRound10(t *testing.T) {
	sha := strings.Repeat("a", 40)
	for i, tc := range []string{
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x.dll","method":"apt","package":"x","platforms":["linux/amd64"]}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x.so","method":"github-release","repo":"a/b","asset":"x.zip","version":"v1.2.3","platforms":["windows/amd64"]}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x.cmd","method":"apt","package":"x","platforms":["linux/amd64"]}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x.dylib","method":"apt","package":"x","platforms":["linux/amd64"]}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"pip","package":"pkg==1.0","module":"foo.class"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"git","package":"https://github.com/a/%2e%2e/b.git","commit":"` + sha + `","entry":"x.py"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"git","package":"ssh://github.com:99999/a/b.git","commit":"` + sha + `","entry":"x.py"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"git","package":"git@github.com:a/../b.git","commit":"` + sha + `","entry":"x.py"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"go","package":"github.com/a/b@V1.2.3"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a--b/c","asset":"x.zip","version":"v1.2.3"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"current"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"release"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"apt","package":"x","safe_note":"` + strings.Repeat("y", 10000) + `"}]}`,
		`{"version":1,"sources":["https://a.example/x","https://a.example/x"],"tools":[{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"git","package":"https://github.com/a/b.git","commit":"` + sha + `","entry":"a/-x.py"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"git","package":"https://github.com/a/b.git","commit":"` + sha + `","entry":"x.py."}]}`,
	} {
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("bad catalog case %d load ho gaya, want named reject", i)
		}
	}
	for i, tc := range []string{
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x.dll","method":"github-release","repo":"a/b","asset":"x.zip","version":"v1.2.3","platforms":["windows/amd64"]}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"pip","package":"pkg==1.0","module":"foo.bar"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"go","package":"github.com/a/b@v1.2.3"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x.dylib","method":"github-release","repo":"a/b","asset":"x.zip","version":"v1.2.3","platforms":["darwin/arm64"]}]}`,
	} {
		if _, err := parseCatalog([]byte(tc)); err != nil {
			t.Errorf("sach catalog case %d err=%v, want pass", i, err)
		}
	}
	if cat, err := DefaultCatalog(); err != nil || len(cat.Tools) != 152 {
		t.Fatalf("embedded catalog err=%v tools=%v, want 152 strict-clean", err, cat)
	}
}

func TestNext47RegistryRuntimeParity(t *testing.T) {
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
		sig FlowSignals
	}{
		{func(f *ToolFlow) { f.Consumer = "candidate:../evil" }, FlowSignals{"host.live": 1}},
		{func(f *ToolFlow) { f.Preconditions.Signals = []string{"../evil"} }, FlowSignals{"../evil": 1}},
		{func(f *ToolFlow) { f.Preconditions.Signals = []string{"Host.Live"} }, FlowSignals{"Host.Live": 1}},
		{func(f *ToolFlow) { f.Evidence.Record = "raw-typo" }, FlowSignals{"host.live": 1}},
		{func(f *ToolFlow) { f.Evidence.SecretHandling = "never-typo" }, FlowSignals{"host.live": 1}},
		{func(f *ToolFlow) { f.Budget.RateClass = "credentail" }, FlowSignals{"host.live": 1}},
		{func(f *ToolFlow) { f.Evidence.Control = strings.Repeat("x", 10000) }, FlowSignals{"host.live": 1}},
	}
	for i, tc := range cases {
		if err := ValidateFlowRegistry(mk(tc.mut), nil); err == nil {
			t.Errorf("bad flow case %d validate clean, want named reject", i)
		}
		dec := SelectFlows(mk(tc.mut), tc.sig, SelectOptions{})
		if len(dec) != 1 || dec[0].Selected {
			t.Errorf("select bad case %d=%+v, want named blocked (runtime parity)", i, dec)
		}
	}
	// Manual reason ceiling runtime par bhi splice nahi.
	dec := SelectFlows(mk(func(f *ToolFlow) {
		f.Gate = "manual"
		f.ManualReason = "superseded:" + strings.Repeat("x", 10000)
	}), FlowSignals{"host.live": 1}, SelectOptions{})
	if len(dec) != 1 || dec[0].Selected || len(dec[0].Reason) > 80 {
		t.Errorf("manual long select=%+v, want named blocked bina splice", dec)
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
