package tools

// NEXT49 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, 46 seed row + built argv ek-ek dobara audit:
// dup-argv 23 row, distinct-argv root-only whois/
// urlcrazy, keys/auth, manual/superseded, passive-
// union/osint root-only -- title-guess/census-gaming
// 0, external ran 28/152 fake se nahi). Fix classes
// jo specific count nahi badhate, pichle rounds se
// alag shape, har class pehle probe-FAIL sabit:
//  1. Argv secret round-6 (access-key/secret-key/
//     shared-secret/webhook-secret/hmac-key/totp/
//     passphrase/bearer/aws-session-token/master-key/
//     session-key/auth-code/recovery-code) + header
//     x-secret/x-password/apikey/auth/bearer/x-otp/
//     x-session.
//  2. Argv budget agla roop: --max-qps, hour budget
//     requests-per-hour (rate*3600), rate-per-minute,
//     max-connections/connection-limit/thread-count/
//     num-workers/worker-count/max-workers, socket/
//     response/server timeout, max-attempts/attempts
//     retry, max-links/crawl-limit expansion, glued
//     samet.
//  3. Parser secret round-7 (mfa_code/totp/access_key/
//     secret_key/session_key/auth_code/
//     authorization_code/recovery_code/bearer/hmac/
//     master_key assignment + quoted + encoded parity)
//     + wrapper values/entries/output/found +
//     findings/issues/alerts object wrapper + JSON
//     domain/address/target/link/href key + ws/wss/ftp
//     URL + host angle/label + port dash-separator/
//     bad-tukda salvage.
//  4. Catalog round-12: source secret query key agla
//     roop, source host underscore/empty-label,
//     source double-slash, pip ==latest float, asset
//     {version} bina version, repo owner >39, pip-git/
//     scp encoded dotdot.
//  5. Registry runtime parity agla roop: duplicate
//     tool set, version_floor, id tool-prefix, core
//     builder/dedicated parser pairing, superseded
//     dotted-unresolved/cycle select-side; manual_
//     reason enum decide-side.

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext49CensusSach(t *testing.T) {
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

func next49Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext49ArgvSecretRound6(t *testing.T) {
	auto := next49Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{
		"--access-key", "--secret-key", "--shared-secret",
		"--webhook-secret", "--hmac-key", "--totp",
		"--passphrase", "--bearer", "--aws-session-token",
		"--master-key", "--session-key", "--auth-code",
		"--recovery-code",
	} {
		argv := []string{"httpx", fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{
		"X-Secret: SECRETVAL", "X-Password: SECRETVAL",
		"Apikey: SECRETVAL", "Auth: SECRETVAL",
		"Bearer: SECRETVAL", "X-Otp: SECRETVAL",
		"X-Session: SECRETVAL",
	} {
		argv := []string{"curl", "-H", h, "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--access-key", "env:ACCESS_KEY", "-u", "https://lab.example.test/"},
		{"httpx", "--secret-key", "staged/key.txt", "-u", "https://lab.example.test/"},
		{"httpx", "--passphrase", "env:PASSPHRASE", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}

func TestNext49ArgvBudgetRound(t *testing.T) {
	auto := next49Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100) // rate 5/s, timeout 260, maxreq 1000, par 5
	scope := []string{"example.test"}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--max-qps", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "-max-qps999999"},
		{"httpx", "-u", "https://lab.example.test/", "--requests-per-hour", "99999999"},
		{"httpx", "-u", "https://lab.example.test/", "--rate-per-minute", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--max-connections", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--connection-limit", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--thread-count", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--num-workers", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--worker-count", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--max-workers", "999"},
		{"curl", "--socket-timeout", "999999", "https://lab.example.test/"},
		{"curl", "--response-timeout", "999999", "https://lab.example.test/"},
		{"curl", "--server-timeout", "999999", "https://lab.example.test/"},
		{"httpx", "-u", "https://lab.example.test/", "--max-attempts", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--attempts", "999"},
		{"katana", "-u", "https://lab.example.test/", "--max-links", "999999"},
		{"katana", "-u", "https://lab.example.test/", "--crawl-limit", "999999"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--max-qps", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--requests-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--rate-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--max-connections", "5"},
		{"curl", "--socket-timeout", "10", "https://lab.example.test/"},
		{"httpx", "-u", "https://lab.example.test/", "--max-attempts", "3"},
		{"katana", "-u", "https://lab.example.test/", "--max-links", "100"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx",
		[]string{"httpx", "--max-qps999999",
			"--requests-per-hour", "99999999",
			"--rate-per-minute999999", "--max-workers999",
			"--max-links", "999999", "--socket-timeout999999"}, b)
	if strings.Join(rw, " ") !=
		"httpx --max-qps5 --requests-per-hour 18000 --rate-per-minute300 --max-workers5 --max-links 1000 --socket-timeout260" {
		t.Errorf("rewrite budget=%q, want qps/hour/minute/par/links/timeout clamp", rw)
	}
}

func TestNext49ParserSecretDataLoss(t *testing.T) {
	sec := next49Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{
		"mfa_code=MARKERVAL", "totp=MARKERVAL",
		"access_key=MARKERVAL", "secret_key=MARKERVAL",
		"session_key=MARKERVAL", "auth_code=MARKERVAL",
		"authorization_code=MARKERVAL",
		"recovery_code=MARKERVAL", "bearer=MARKERVAL",
		"hmac=MARKERVAL", "master_key=MARKERVAL",
		`"mfa_code":"MARKERVAL"`, `"secret_key":"MARKERVAL"`,
		`"session_key":"MARKERVAL"`, `"access_key":"MARKERVAL"`,
		"verification_code%3DMARKERVAL", "jwt%3DMARKERVAL",
		"credentials%3DMARKERVAL", "passphrase%3DMARKERVAL",
		"pwd%3DMARKERVAL", "jsessionid%3DMARKERVAL",
	} {
		raw := `{"url":"https://a.example.test/x","title":` +
			fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 ||
			strings.Contains(r.Records[0].Fields["class"], "MARKERVAL") {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	host := next49Auto()
	host.Parser = "parseHostLines"
	for raw, want := range map[string]int{
		`{"values":["a.example.test","b.example.test"]}`: 2,
		`{"entries":["a.example.test"]}`:                 1,
		`{"output":["a.example.test"]}`:                  1,
		`{"found":["a.example.test"]}`:                   1,
		"<a.example.test>":                               1,
		"host=a.example.test":                            1,
		"a.example.test":                                 1,
	} {
		if r := ParseFlowOutput("subfinder", host, raw); len(r.Records) != want {
			t.Errorf("host raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	jf := next49Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"findings":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"issues":[{"url":"https://a.example.test/x"}]}`:   1,
		`{"alerts":[{"url":"https://a.example.test/x"}]}`:   1,
		`{"values":["https://a.example.test/x"]}`:           1,
		`{"entries":["https://a.example.test/x"]}`:          1,
		`{"domain":"a.example.test"}`:                       1,
		`{"address":"a.example.test"}`:                      1,
		`{"target":"https://a.example.test/x"}`:             1,
		`{"link":"https://a.example.test/x"}`:               1,
		`{"href":"https://a.example.test/x"}`:               1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next49Auto()
	urlf.Parser = "parseURLLines"
	for raw, want := range map[string]int{
		"ws://a.example.test/socket":  1,
		"wss://a.example.test/socket": 1,
		"ftp://a.example.test/file":   1,
		"https://a.example.test/x":    1,
	} {
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != want {
			t.Errorf("url raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	port := next49Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test - 443":     1,
		"a.example.test:443,99999": 1, // bad tukda gira, sach port raha
		"a.example.test:443,https": 1,
		"a.example.test:99999":     0, // sirf bad port, guess nahi
		"a.example.test:443":       1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}

func TestNext49CatalogRound12(t *testing.T) {
	sha := strings.Repeat("a", 40)
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for i, tc := range []string{
		`{"version":1,"sources":["https://example.test/x?auth=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?api-key=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?refresh_token=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?jwt=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?sid=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test//a/b"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://a_b.example.test/x"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example..test/x"],"tools":[` + apt + `]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"pip","package":"foo==latest"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x_{version}.zip"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"` + strings.Repeat("a", 40) + `/b","asset":"x.zip","version":"v1.2.3"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"git","package":"git@github.com:%2e%2e/b.git","commit":"` + sha + `","entry":"x.py"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"pip","package":"git+https://github.com/a/../b.git@` + sha + `"}]}`,
	} {
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("bad catalog case %d load ho gaya, want named reject", i)
		}
	}
	for i, tc := range []string{
		// Trailing-dot FQDN source sach hai.
		`{"version":1,"sources":["https://example.test./x"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?p=1"],"tools":[` + apt + `]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"pip","package":"foo==1.2.3"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x_{version}.zip","version":"v1.2.3"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"` + strings.Repeat("a", 39) + `/b","asset":"x.zip","version":"v1.2.3"}]}`,
	} {
		if _, err := parseCatalog([]byte(tc)); err != nil {
			t.Errorf("sach catalog case %d err=%v, want pass", i, err)
		}
	}
	if cat, err := DefaultCatalog(); err != nil || len(cat.Tools) != 152 {
		t.Fatalf("embedded catalog err=%v tools=%v, want 152 strict-clean", err, cat)
	}
}

func TestNext49RegistryRuntimeParity(t *testing.T) {
	mk := func(mut func(*ToolFlow)) *FlowRegistry {
		f := ToolFlow{ID: "httpx.f1", Title: "t", Phase: "hunt", Gate: "auto",
			ArgvBuilder: "httpx.liveProbe", Parser: "parseHttpxJSON",
			Consumer:      "evidence",
			Preconditions: FlowPreconditions{Signals: []string{"host.live"}}}
		mut(&f)
		return &FlowRegistry{Sets: []ToolFlowSet{{Tool: "httpx", Flows: []ToolFlow{f}}}}
	}
	cases := []func(*ToolFlow){
		func(f *ToolFlow) { f.SupersededBy = "nope.f9" },
		func(f *ToolFlow) { f.ID = "other.f1" },
		func(f *ToolFlow) { f.ArgvBuilder = "katana.crawl" },
		func(f *ToolFlow) { f.Parser = "parseNaabuJSON" },
		func(f *ToolFlow) {
			f.Gate = "manual"
			f.ManualReason = "bogus-reason"
		},
	}
	for i, mut := range cases {
		if err := ValidateFlowRegistry(mk(mut), nil); err == nil {
			t.Errorf("bad flow case %d validate clean, want named reject", i)
		}
		dec := SelectFlows(mk(mut), FlowSignals{"host.live": 1},
			SelectOptions{})
		if len(dec) != 1 || dec[0].Selected {
			t.Errorf("select bad case %d=%+v, want named blocked (runtime parity)", i, dec)
		}
	}
	// Duplicate tool set: pehla sach, dusra blocked.
	dup := mk(func(f *ToolFlow) {})
	second := dup.Sets[0].Flows[0]
	second.ID = "httpx.f2"
	dup.Sets = append(dup.Sets, ToolFlowSet{Tool: "HTTPX",
		Flows: []ToolFlow{second}})
	if err := ValidateFlowRegistry(dup, nil); err == nil {
		t.Errorf("duplicate tool set validate clean, want reject")
	}
	dec := SelectFlows(dup, FlowSignals{"host.live": 1}, SelectOptions{})
	sel := 0
	for _, d := range dec {
		if d.Selected {
			sel++
		}
	}
	if sel != 1 {
		t.Errorf("duplicate tool set selected=%d dec=%+v, want 1", sel, dec)
	}
	// Version floor float/whitespace select-side blocked.
	for _, floor := range []string{"latest", "v1 2"} {
		reg := mk(func(f *ToolFlow) {})
		reg.Sets[0].VersionFloor = floor
		if err := ValidateFlowRegistry(reg, nil); err == nil {
			t.Errorf("version_floor %q validate clean, want reject", floor)
		}
		if d := SelectFlows(reg, FlowSignals{"host.live": 1},
			SelectOptions{}); len(d) != 1 || d[0].Selected {
			t.Errorf("version_floor %q select=%+v, want blocked", floor, d)
		}
	}
	// Superseded cycle dono blocked.
	cyc := &FlowRegistry{Sets: []ToolFlowSet{{Tool: "httpx", Flows: []ToolFlow{
		{ID: "httpx.f1", Title: "t", Phase: "hunt", Gate: "auto",
			ArgvBuilder: "httpx.liveProbe", Parser: "parseHttpxJSON",
			Consumer: "evidence", SupersededBy: "httpx.f2",
			Preconditions: FlowPreconditions{Signals: []string{"host.live"}}},
		{ID: "httpx.f2", Title: "t", Phase: "hunt", Gate: "auto",
			ArgvBuilder: "httpx.liveProbe", Parser: "parseHttpxJSON",
			Consumer: "evidence", SupersededBy: "httpx.f1",
			Preconditions: FlowPreconditions{Signals: []string{"host.live"}}},
	}}}}
	if err := ValidateFlowRegistry(cyc, nil); err == nil {
		t.Errorf("superseded cycle validate clean, want reject")
	}
	for _, d := range SelectFlows(cyc, FlowSignals{"host.live": 1},
		SelectOptions{}) {
		if d.Selected {
			t.Errorf("superseded cycle select=%+v, want blocked", d)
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
