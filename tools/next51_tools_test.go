package tools

// NEXT51 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-8 (consumer-key/app-key/
//     application-key/secret-token/auth-key/
//     user/login/root/ssh/ftp/smtp-password/
//     oauth-token/oauth-secret/bearer-key/
//     session-cookie/auth-cookie) + header
//     x-auth-key/x-consumer-key/x-app-key/
//     api-secret/x-secret-key/x-access-key/
//     x-private-key/x-signing-key + URL-query/
//     body secret (NEXT50 named baki band).
//  2. Argv budget agla roop: queries-per-second/
//     req-per-sec/rate-limit-per-second rate,
//     queries-per-minute/qpm/max-qpm minute,
//     worker-threads/thread-limit/concurrency-
//     level/parallel-level, overall/http/network/
//     deadline timeout, retry-max/max-retry/
//     retries-limit, max-crawl-pages/crawl-url-
//     limit/request-limit expansion, max-crawl-
//     depth/depth-limit depth, glued samet.
//  3. Parser secret round-9 (app_key/
//     application_key/auth_key assignment +
//     encoded/quoted parity, header x-auth-key/
//     api-secret parity) + wrapper nodes/
//     elements/rows/output + JSON page_url/
//     request_url/full_url/absolute_url +
//     host_name/server/asset key + address-URL
//     endpoint sach + telnet/smb/mysql/postgres/
//     redis/mongodb/amqp/mqtt/rtsp URL + port
//     paren/bracket-multi/ports-label/proto-open/
//     ulta-proto-open/open-first.
//  4. Catalog round-14: source secret query key
//     agla roop + encoded/semicolon separator,
//     source host >253 + URL >2048, naam/binary
//     >64, float rolling/preview/unstable/
//     testing, npm chaar-hissa version.
//  5. Registry runtime parity agla roop: tool
//     space/case-variant + superseded_by
//     case-variant select-side (NEXT50 named
//     baki band).

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext51CensusSach(t *testing.T) {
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

func next51Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext51ArgvSecretRound8(t *testing.T) {
	auto := next51Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{
		"--consumer-key", "--app-key", "--application-key",
		"--secret-token", "--auth-key", "--user-password",
		"--login-password", "--root-password", "--ssh-password",
		"--ftp-password", "--smtp-password", "--oauth-token",
		"--oauth-secret", "--bearer-key", "--session-cookie",
		"--auth-cookie",
	} {
		argv := []string{"httpx", fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{
		"X-Auth-Key: SECRETVAL", "X-Consumer-Key: SECRETVAL",
		"X-App-Key: SECRETVAL", "Api-Secret: SECRETVAL",
		"X-Secret-Key: SECRETVAL", "X-Access-Key: SECRETVAL",
		"X-Private-Key: SECRETVAL", "X-Signing-Key: SECRETVAL",
	} {
		argv := []string{"curl", "-H", h, "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	// URL-query/body secret (named baki band).
	for _, argv := range [][]string{
		{"curl", "https://lab.example.test/x?api_key=SECRETVAL"},
		{"curl", "https://lab.example.test/x?token=SECRETVAL"},
		{"curl", "--data", "password=SECRETVAL", "https://lab.example.test/"},
		{"curl", "-d", "api_key=SECRETVAL", "https://lab.example.test/"},
		{"curl", "--form", "password=SECRETVAL", "https://lab.example.test/"},
		{"curl", "--json", `{"password":"SECRETVAL"}`, "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--consumer-key", "env:CONSUMER_KEY", "-u", "https://lab.example.test/"},
		{"httpx", "--oauth-token", "staged/token.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
		{"curl", "--data", "@staged/body.txt", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}

func TestNext51ArgvBudgetRound(t *testing.T) {
	auto := next51Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--queries-per-second", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--req-per-sec", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--rate-limit-per-second", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "-queries-per-second999999"},
		{"httpx", "-u", "https://lab.example.test/", "--queries-per-minute", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--qpm", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--max-qpm", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--worker-threads", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--thread-limit", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--concurrency-level", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--parallel-level", "999"},
		{"curl", "--overall-timeout", "999999", "https://lab.example.test/"},
		{"curl", "--http-timeout", "999999", "https://lab.example.test/"},
		{"curl", "--network-timeout", "999999", "https://lab.example.test/"},
		{"curl", "--deadline-timeout", "999999", "https://lab.example.test/"},
		{"httpx", "-u", "https://lab.example.test/", "--retry-max", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--max-retry", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--retries-limit", "999"},
		{"katana", "-u", "https://lab.example.test/", "--max-crawl-pages", "999999"},
		{"katana", "-u", "https://lab.example.test/", "--crawl-url-limit", "999999"},
		{"katana", "-u", "https://lab.example.test/", "--request-limit", "999999"},
		{"katana", "-u", "https://lab.example.test/", "--max-crawl-depth", "999"},
		{"katana", "-u", "https://lab.example.test/", "--depth-limit", "999"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--queries-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--qpm", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--worker-threads", "5"},
		{"curl", "--overall-timeout", "10", "https://lab.example.test/"},
		{"httpx", "-u", "https://lab.example.test/", "--retry-max", "3"},
		{"katana", "-u", "https://lab.example.test/", "--max-crawl-pages", "100"},
		{"katana", "-u", "https://lab.example.test/", "--depth-limit", "3"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx",
		[]string{"httpx", "--queries-per-second999999",
			"--qpm", "999999", "--worker-threads999",
			"--max-crawl-pages", "999999",
			"--overall-timeout999999", "--depth-limit999"}, b)
	if strings.Join(rw, " ") !=
		"httpx --queries-per-second5 --qpm 300 --worker-threads5 --max-crawl-pages 1000 --overall-timeout260 --depth-limit10" {
		t.Errorf("rewrite budget=%q, want rate/minute/par/limit/timeout/depth clamp", rw)
	}
}

func TestNext51ParserSecretDataLoss(t *testing.T) {
	sec := next51Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{
		"app_key=MARKERVAL", "application_key=MARKERVAL",
		"auth_key=MARKERVAL",
		"X-Auth-Key: MARKERVAL", "Api-Secret: MARKERVAL",
		"app_key%3DMARKERVAL", "auth_key%3DMARKERVAL",
		`"app_key":"MARKERVAL"`, `"auth_key":"MARKERVAL"`,
	} {
		raw := `{"url":"https://a.example.test/x","title":` +
			fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 ||
			strings.Contains(r.Records[0].Fields["class"], "MARKERVAL") {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	host := next51Auto()
	host.Parser = "parseHostLines"
	for raw, want := range map[string]int{
		`{"nodes":["a.example.test","b.example.test"]}`: 2,
		`{"elements":["a.example.test"]}`:               1,
		`{"rows":["a.example.test"]}`:                   1,
		"a.example.test":                                1,
	} {
		if r := ParseFlowOutput("subfinder", host, raw); len(r.Records) != want {
			t.Errorf("host raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	jf := next51Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"nodes":[{"url":"https://a.example.test/x"}]}`:    1,
		`{"elements":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"rows":[{"url":"https://a.example.test/x"}]}`:     1,
		`{"output":[{"url":"https://a.example.test/x"}]}`:   1,
		`{"nodes":["https://a.example.test/x"]}`:            1,
		`{"rows":["https://a.example.test/x"]}`:             1,
		`{"page_url":"https://a.example.test/x"}`:           1,
		`{"request_url":"https://a.example.test/x"}`:        1,
		`{"full_url":"https://a.example.test/x"}`:           1,
		`{"absolute_url":"https://a.example.test/x"}`:       1,
		`{"host_name":"a.example.test"}`:                    1,
		`{"server":"a.example.test"}`:                       1,
		`{"asset":"a.example.test"}`:                        1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	// address-URL endpoint hai, host record nahi.
	r := ParseFlowOutput("x", jf, `{"address":"https://a.example.test/x"}`)
	if len(r.Records) != 1 || r.Records[0].Kind != KindEndpoint ||
		r.Records[0].Host != "a.example.test" {
		t.Errorf("address-url recs=%+v, want endpoint a.example.test", r.Records)
	}
	urlf := next51Auto()
	urlf.Parser = "parseURLLines"
	for raw, want := range map[string]int{
		"telnet://a.example.test/x":   1,
		"smb://a.example.test/x":      1,
		"mysql://a.example.test/x":    1,
		"postgres://a.example.test/x": 1,
		"redis://a.example.test/x":    1,
		"mongodb://a.example.test/x":  1,
		"amqp://a.example.test/x":     1,
		"mqtt://a.example.test/x":     1,
		"rtsp://a.example.test/x":     1,
		"https://a.example.test/x":    1,
	} {
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != want {
			t.Errorf("url raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	port := next51Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test (443)":         1,
		"a.example.test [443,80]":      2,
		"a.example.test ports: 443,80": 2,
		"a.example.test:443/tcp open":  1,
		"443/tcp open a.example.test":  1,
		"open 443 a.example.test":      1,
		"a.example.test:443-445":       0, // range expand nahi, guess nahi
		"a.example.test:99999":         0,
		"a.example.test:443":           1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}

func TestNext51CatalogRound14(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for i, tc := range []string{
		`{"version":1,"sources":["https://example.test/x?consumer_key=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?app_key=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?oauth_token=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?session_cookie=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?%74oken=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x;token=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://` + strings.Repeat("a.", 130) + `example.test/x"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/` + strings.Repeat("a", 3000) + `"],"tools":[` + apt + `]}`,
		`{"version":1,"tools":[{"name":"` + strings.Repeat("a", 200) + `","category":"misc","binary":"x","method":"apt","package":"x"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"` + strings.Repeat("b", 200) + `","method":"apt","package":"x"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"rolling"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"preview"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"unstable"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"testing"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"npm","package":"foo@1.2.3.4"}]}`,
	} {
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("bad catalog case %d load ho gaya, want named reject", i)
		}
	}
	for i, tc := range []string{
		`{"version":1,"sources":["https://example.test/x?p=1"],"tools":[` + apt + `]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"npm","package":"foo@1.2.3-beta"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"v1.2.3"}]}`,
	} {
		if _, err := parseCatalog([]byte(tc)); err != nil {
			t.Errorf("sach catalog case %d err=%v, want pass", i, err)
		}
	}
	if cat, err := DefaultCatalog(); err != nil || len(cat.Tools) != 152 {
		t.Fatalf("embedded catalog err=%v tools=%v, want 152 strict-clean", err, cat)
	}
}

func TestNext51RegistryRuntimeParity(t *testing.T) {
	mk := func(mut func(*ToolFlow)) *FlowRegistry {
		f := ToolFlow{ID: "httpx.f1", Title: "t", Phase: "hunt", Gate: "auto",
			ArgvBuilder: "httpx.liveProbe", Parser: "parseHttpxJSON",
			Consumer:      "evidence",
			Preconditions: FlowPreconditions{Signals: []string{"host.live"}}}
		mut(&f)
		return &FlowRegistry{Sets: []ToolFlowSet{{Tool: "httpx", Flows: []ToolFlow{f}}}}
	}
	cat, err := DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	catalog := map[string]bool{}
	for _, tool := range cat.Tools {
		catalog[tool.Name] = true
	}
	// Tool space/case-variant: validator reject,
	// select bhi named blocked (pehle selected).
	for _, tool := range []string{" httpx", "HTTPX"} {
		reg := mk(func(f *ToolFlow) {})
		reg.Sets[0].Tool = tool
		reg.Sets[0].Flows[0].ID = tool + ".f1"
		if err := ValidateFlowRegistry(reg, catalog); err == nil {
			t.Errorf("tool %q validate clean, want reject", tool)
		}
		if d := SelectFlows(reg, FlowSignals{"host.live": 1},
			SelectOptions{}); len(d) != 1 || d[0].Selected {
			t.Errorf("tool %q select=%+v, want named blocked", tool, d)
		}
	}
	// Superseded case-variant bare naam (NEXT50
	// named baki): validator reject, select blocked.
	reg := mk(func(f *ToolFlow) { f.SupersededBy = "DNSX" })
	if err := ValidateFlowRegistry(reg, catalog); err == nil {
		t.Errorf("superseded DNSX validate clean, want reject")
	}
	if d := SelectFlows(reg, FlowSignals{"host.live": 1},
		SelectOptions{}); len(d) != 1 || d[0].Selected {
		t.Errorf("superseded DNSX select=%+v, want named blocked", d)
	}
	// Exact bare catalog + mixed-case exact sach.
	for _, sup := range []string{"dnsx", "subEX", "native-dedup"} {
		reg := mk(func(f *ToolFlow) { f.SupersededBy = sup })
		if err := ValidateFlowRegistry(reg, catalog); err != nil {
			t.Errorf("superseded %q validate err=%v, want pass", sup, err)
		}
		if d := SelectFlows(reg, FlowSignals{"host.live": 1},
			SelectOptions{}); len(d) != 1 || !d[0].Selected {
			t.Errorf("superseded %q select=%+v, want selected", sup, d)
		}
	}
	if err := ValidateFlowRegistry(SeedFlowRegistry(), catalog); err != nil {
		t.Errorf("seed registry err=%v, want pass", err)
	}
}
