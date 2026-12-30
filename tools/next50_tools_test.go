package tools

// NEXT50 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, 46 seed row + built argv ek-ek dobara audit:
// dup-argv 23 row, distinct-argv root-only whois/
// urlcrazy, keys/auth, manual/superseded, passive-
// union/osint root-only -- title-guess/census-gaming
// 0, external ran 28/152 fake se nahi). Fix classes
// jo specific count nahi badhate, pichle rounds se
// alag shape, har class pehle probe-FAIL sabit:
//  1. Argv secret round-7 (client-key/consumer-
//     secret/jwt-secret/signing-secret/db-password/
//     admin-password/github-token/gitlab-token/
//     slack-token/encryption-password/keystore-
//     password/truststore-password/vault-token/
//     account-key) + header x-api-secret/
//     x-client-secret/x-refresh-token/x-jwt/x-bearer/
//     secret-key/x-mfa/x-totp/token/session.
//  2. Argv budget agla roop: --max-rpm/--rpm minute,
//     day budget requests-per-day/rate-per-day
//     (rate*86400), parallel-requests/concurrent-
//     limit/max-concurrent/socket-limit, session/
//     auth/proxy/gateway timeout, retry-limit/
//     num-retries/max-tries, page/url/link-limit +
//     crawl-pages expansion, recursion/crawl-level
//     depth, glued samet.
//  3. Parser secret round-8 (client_key/account_key/
//     vault_key/consumer_key/otp_code/access_code/
//     login_code/reset_code/invite_code/
//     security_code/pin_code/one_time_code
//     assignment + quoted + encoded parity, header
//     parity, provider SG./dckr_pat_/sq0atp-/
//     xkeysib-) + wrapper list/collection/payload/
//     response + vulnerabilities/matches/hits object
//     wrapper + JSON uri/location/endpoint_url +
//     site/fqdn/subdomain key + ldap/ssh/gopher/dict
//     URL + host target=/fqdn= label + port bracket/
//     label/at/semicolon-multi.
//  4. Catalog round-13: source secret query key agla
//     roop, source host label >63, source path
//     backslash, repo naam >100, float naam
//     prod/lts/snapshot.
//  5. Registry runtime parity agla roop: superseded
//     bare-unresolved + empty tool set select-side.

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext50CensusSach(t *testing.T) {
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

func next50Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext50ArgvSecretRound7(t *testing.T) {
	auto := next50Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{
		"--client-key", "--consumer-secret", "--jwt-secret",
		"--signing-secret", "--db-password", "--admin-password",
		"--github-token", "--gitlab-token", "--slack-token",
		"--encryption-password", "--keystore-password",
		"--truststore-password", "--vault-token", "--account-key",
	} {
		argv := []string{"httpx", fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{
		"X-Api-Secret: SECRETVAL", "X-Client-Secret: SECRETVAL",
		"X-Refresh-Token: SECRETVAL", "X-Jwt: SECRETVAL",
		"X-Bearer: SECRETVAL", "Secret-Key: SECRETVAL",
		"X-Mfa: SECRETVAL", "X-Totp: SECRETVAL",
		"Token: SECRETVAL", "Session: SECRETVAL",
	} {
		argv := []string{"curl", "-H", h, "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--client-key", "env:CLIENT_KEY", "-u", "https://lab.example.test/"},
		{"httpx", "--db-password", "staged/db.txt", "-u", "https://lab.example.test/"},
		{"httpx", "--vault-token", "env:VAULT_TOKEN", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}

func TestNext50ArgvBudgetRound(t *testing.T) {
	auto := next50Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100) // rate 5/s, timeout 260, maxreq 1000, par 5
	scope := []string{"example.test"}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--max-rpm", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--rpm", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "-rpm999999"},
		{"httpx", "-u", "https://lab.example.test/", "--requests-per-day", "99999999"},
		{"httpx", "-u", "https://lab.example.test/", "--rate-per-day", "99999999"},
		{"httpx", "-u", "https://lab.example.test/", "-requests-per-day99999999"},
		{"httpx", "-u", "https://lab.example.test/", "--parallel-requests", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--concurrent-limit", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--max-concurrent", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--socket-limit", "999"},
		{"curl", "--session-timeout", "999999", "https://lab.example.test/"},
		{"curl", "--auth-timeout", "999999", "https://lab.example.test/"},
		{"curl", "--proxy-timeout", "999999", "https://lab.example.test/"},
		{"curl", "--gateway-timeout", "999999", "https://lab.example.test/"},
		{"httpx", "-u", "https://lab.example.test/", "--retry-limit", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--num-retries", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--max-tries", "999"},
		{"katana", "-u", "https://lab.example.test/", "--page-limit", "999999"},
		{"katana", "-u", "https://lab.example.test/", "--url-limit", "999999"},
		{"katana", "-u", "https://lab.example.test/", "--link-limit", "999999"},
		{"katana", "-u", "https://lab.example.test/", "--crawl-pages", "999999"},
		{"katana", "-u", "https://lab.example.test/", "--recursion-level", "999"},
		{"katana", "-u", "https://lab.example.test/", "--crawl-level", "999"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--max-rpm", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--requests-per-day", "432000"},
		{"httpx", "-u", "https://lab.example.test/", "--parallel-requests", "5"},
		{"curl", "--session-timeout", "10", "https://lab.example.test/"},
		{"httpx", "-u", "https://lab.example.test/", "--retry-limit", "3"},
		{"katana", "-u", "https://lab.example.test/", "--page-limit", "100"},
		{"katana", "-u", "https://lab.example.test/", "--recursion-level", "3"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx",
		[]string{"httpx", "--max-rpm999999",
			"--requests-per-day", "99999999",
			"--rate-per-day99999999", "--max-concurrent999",
			"--page-limit", "999999", "--session-timeout999999",
			"--recursion-level999"}, b)
	if strings.Join(rw, " ") !=
		"httpx --max-rpm300 --requests-per-day 432000 --rate-per-day432000 --max-concurrent5 --page-limit 1000 --session-timeout260 --recursion-level10" {
		t.Errorf("rewrite budget=%q, want rpm/day/par/limit/timeout/depth clamp", rw)
	}
}

func TestNext50ParserSecretDataLoss(t *testing.T) {
	sec := next50Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{
		"client_key=MARKERVAL", "account_key=MARKERVAL",
		"vault_key=MARKERVAL", "consumer_key=MARKERVAL",
		"otp_code=MARKERVAL", "access_code=MARKERVAL",
		"login_code=MARKERVAL", "reset_code=MARKERVAL",
		"invite_code=MARKERVAL", "security_code=MARKERVAL",
		"pin_code=MARKERVAL", "one_time_code=MARKERVAL",
		"X-Api-Secret: MARKERVAL", "X-Client-Secret: MARKERVAL",
		"X-Refresh-Token: MARKERVAL", "X-Jwt: MARKERVAL",
		"client_key%3DMARKERVAL", "otp_code%3DMARKERVAL",
		`"client_key":"MARKERVAL"`, `"otp_code":"MARKERVAL"`,
		"SG.MARKERVALMARKERVAL12.MARKERVALMARKERVAL1234567890abcd",
		"dckr_pat_MARKERVALMARKERVAL12",
		"sq0atp-MARKERVALMARKERVAL",
		"xkeysib-MARKERVALMARKERVAL1234567890",
	} {
		raw := `{"url":"https://a.example.test/x","title":` +
			fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 ||
			strings.Contains(r.Records[0].Fields["class"], "MARKERVAL") {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	host := next50Auto()
	host.Parser = "parseHostLines"
	for raw, want := range map[string]int{
		`{"list":["a.example.test","b.example.test"]}`: 2,
		`{"collection":["a.example.test"]}`:            1,
		`{"payload":["a.example.test"]}`:               1,
		`{"response":["a.example.test"]}`:              1,
		"target=a.example.test":                        1,
		"fqdn=a.example.test":                          1,
		"a.example.test":                               1,
	} {
		if r := ParseFlowOutput("subfinder", host, raw); len(r.Records) != want {
			t.Errorf("host raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	jf := next50Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"vulnerabilities":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"matches":[{"url":"https://a.example.test/x"}]}`:         1,
		`{"hits":[{"url":"https://a.example.test/x"}]}`:            1,
		`{"list":["https://a.example.test/x"]}`:                    1,
		`{"collection":["https://a.example.test/x"]}`:              1,
		`{"payload":["https://a.example.test/x"]}`:                 1,
		`{"response":["https://a.example.test/x"]}`:                1,
		`{"uri":"https://a.example.test/x"}`:                       1,
		`{"location":"https://a.example.test/x"}`:                  1,
		`{"endpoint_url":"https://a.example.test/x"}`:              1,
		`{"site":"a.example.test"}`:                                1,
		`{"fqdn":"a.example.test"}`:                                1,
		`{"subdomain":"a.example.test"}`:                           1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next50Auto()
	urlf.Parser = "parseURLLines"
	for raw, want := range map[string]int{
		"ldap://a.example.test/x":   1,
		"ssh://a.example.test/x":    1,
		"gopher://a.example.test/x": 1,
		"dict://a.example.test/x":   1,
		"https://a.example.test/x":  1,
	} {
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != want {
			t.Errorf("url raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	port := next50Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test [443]":    1,
		"a.example.test port 443": 1,
		"443@a.example.test":      1,
		"a.example.test:443;80":   2,
		"a.example.test:99999":    0, // sirf bad port, guess nahi
		"a.example.test:443":      1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}

func TestNext50CatalogRound13(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for i, tc := range []string{
		`{"version":1,"sources":["https://example.test/x?client_key=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?bearer=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?cookie=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?private_key=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?reset_token=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://` + strings.Repeat("a", 64) + `.example.test/x"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/a\\b"],"tools":[` + apt + `]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/` + strings.Repeat("b", 101) + `","asset":"x.zip","version":"v1.2.3"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"prod"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"lts"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"snapshot"}]}`,
	} {
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("bad catalog case %d load ho gaya, want named reject", i)
		}
	}
	for i, tc := range []string{
		`{"version":1,"sources":["https://` + strings.Repeat("a", 63) + `.example.test/x"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?p=1"],"tools":[` + apt + `]}`,
		// npm prerelease exact pin sach hai, float nahi.
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"npm","package":"foo@1.2.3-beta"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/` + strings.Repeat("b", 100) + `","asset":"x.zip","version":"v1.2.3"}]}`,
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

func TestNext50RegistryRuntimeParity(t *testing.T) {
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
	// Superseded bare-unresolved: validator reject,
	// select bhi named blocked (pehle selected tha).
	reg := mk(func(f *ToolFlow) { f.SupersededBy = "nope-tool" })
	if err := ValidateFlowRegistry(reg, catalog); err == nil {
		t.Errorf("superseded bare-unresolved validate clean, want reject")
	}
	if d := SelectFlows(reg, FlowSignals{"host.live": 1},
		SelectOptions{}); len(d) != 1 || d[0].Selected {
		t.Errorf("superseded bare-unresolved select=%+v, want named blocked", d)
	}
	// Bare catalog tool + native-dedup sach pass hain.
	for _, sup := range []string{"dnsx", "native-dedup"} {
		reg := mk(func(f *ToolFlow) { f.SupersededBy = sup })
		if err := ValidateFlowRegistry(reg, catalog); err != nil {
			t.Errorf("superseded %q validate err=%v, want pass", sup, err)
		}
		if d := SelectFlows(reg, FlowSignals{"host.live": 1},
			SelectOptions{}); len(d) != 1 || !d[0].Selected {
			t.Errorf("superseded %q select=%+v, want selected", sup, d)
		}
	}
	// Empty tool set: validator reject, select blocked.
	empty := mk(func(f *ToolFlow) {})
	empty.Sets[0].Tool = ""
	empty.Sets[0].Flows[0].ID = ".f1"
	if err := ValidateFlowRegistry(empty, catalog); err == nil {
		t.Errorf("empty tool validate clean, want reject")
	}
	if d := SelectFlows(empty, FlowSignals{"host.live": 1},
		SelectOptions{}); len(d) != 1 || d[0].Selected {
		t.Errorf("empty tool select=%+v, want named blocked", d)
	}
	// Seed sach pass.
	if err := ValidateFlowRegistry(SeedFlowRegistry(), catalog); err != nil {
		t.Errorf("seed registry err=%v, want pass", err)
	}
}
