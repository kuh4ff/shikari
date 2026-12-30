package tools

// NEXT52 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-9 (database-password/
//     api/client/key-passphrase/cert/pfx/redis/
//     mysql/postgres/mongo/ldap/bind-password/
//     gpg/ssh-passphrase/token-secret/api/
//     access-credential/wpa-passphrase/wifi-
//     password) + header x-encryption-key/
//     x-master-key/x-jwt-secret/x-webhook-
//     secret/x-shared-secret/x-database-
//     password/x-passphrase/x-private-token +
//     URL-query/body private_token/access_key/
//     passphrase/auth_key/consumer_secret/
//     session_cookie/api_token.
//  2. Argv budget agla roop: hits/calls/packets-
//     per-second + max-pps/pps rate, req/hits/
//     calls-per-minute minute, parallel-
//     connections/max-sockets/socket-count/
//     connection-count/max-sessions, retry-
//     attempts/attempt-limit, max-crawl-urls/
//     max-entries/entry-limit expansion, crawl-
//     max-depth/max-level/level-limit depth,
//     glued samet. Timeout naam (dns/write/
//     response/idle) pehle se refuse the (probe).
//  3. Parser secret round-10 camelCase
//     (databasePassword/apiPassphrase/
//     privateToken/consumerSecret/tokenSecret/
//     sessionCookie + api.key dot, encoded/
//     quoted parity) + provider pplx/tvly/fc/
//     sbp/re/lin_api/figd/sntrys/ntn/sk_test/
//     r8/jina/e2b + entries object wrapper +
//     ip_address key + target bare-host host
//     sach + grpc/ldaps/dns URL + port
//     space-multi. Snake-case secret naam aur
//     data/items/results/records wrapper pehle
//     se sach the (probe, dobara nahi jode).
//  4. Catalog round-15: source secret query key
//     private_token/access_key/passphrase/
//     auth_key/consumer_secret/api_token +
//     float default/rc. Pip foo==1 exact pin
//     sach hai; go @v1/@latest aur source http
//     named policy baki waisa hi hai.
//  5. Registry runtime parity agla roop:
//     version_floor default/rc float validator
//     + select dono blocked (shared float map,
//     catalog wala hi sach). Duplicate-signal
//     select pin (NEXT38) waisa hi named baki.

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext52CensusSach(t *testing.T) {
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

func next52Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext52ArgvSecretRound9(t *testing.T) {
	auto := next52Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{
		"--database-password", "--api-passphrase",
		"--client-passphrase", "--key-passphrase",
		"--cert-password", "--pfx-password",
		"--redis-password", "--mysql-password",
		"--postgres-password", "--mongo-password",
		"--ldap-password", "--bind-password",
		"--gpg-passphrase", "--ssh-passphrase",
		"--token-secret", "--api-credential",
		"--access-credential", "--wpa-passphrase",
		"--wifi-password",
	} {
		argv := []string{"httpx", fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{
		"X-Encryption-Key: SECRETVAL", "X-Master-Key: SECRETVAL",
		"X-Jwt-Secret: SECRETVAL", "X-Webhook-Secret: SECRETVAL",
		"X-Shared-Secret: SECRETVAL",
		"X-Database-Password: SECRETVAL",
		"X-Passphrase: SECRETVAL", "X-Private-Token: SECRETVAL",
	} {
		argv := []string{"curl", "-H", h, "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"curl", "https://lab.example.test/x?private_token=SECRETVAL"},
		{"curl", "https://lab.example.test/x?access_key=SECRETVAL"},
		{"curl", "https://lab.example.test/x?passphrase=SECRETVAL"},
		{"curl", "https://lab.example.test/x?auth_key=SECRETVAL"},
		{"curl", "https://lab.example.test/x?consumer_secret=SECRETVAL"},
		{"curl", "https://lab.example.test/x?session_cookie=SECRETVAL"},
		{"curl", "https://lab.example.test/x?api_token=SECRETVAL"},
		{"curl", "--data", "passphrase=SECRETVAL", "https://lab.example.test/"},
		{"curl", "--data", "private_token=SECRETVAL", "https://lab.example.test/"},
		{"curl", "--data", "access_key=SECRETVAL", "https://lab.example.test/"},
		{"curl", "--data", "auth_key=SECRETVAL", "https://lab.example.test/"},
		{"curl", "--json", `{"passphrase":"SECRETVAL"}`, "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--database-password", "env:DB_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--token-secret", "staged/token.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}

func TestNext52ArgvBudgetRound(t *testing.T) {
	auto := next52Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--hits-per-second", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--calls-per-second", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--packets-per-second", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--max-pps", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--pps", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "-hits-per-second999999"},
		{"httpx", "-u", "https://lab.example.test/", "--req-per-minute", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--hits-per-minute", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--calls-per-minute", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--parallel-connections", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--max-sockets", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--socket-count", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--connection-count", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--max-sessions", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--retry-attempts", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--attempt-limit", "999"},
		{"katana", "-u", "https://lab.example.test/", "--max-crawl-urls", "999999"},
		{"katana", "-u", "https://lab.example.test/", "--max-entries", "999999"},
		{"katana", "-u", "https://lab.example.test/", "--entry-limit", "999999"},
		{"katana", "-u", "https://lab.example.test/", "--crawl-max-depth", "999"},
		{"katana", "-u", "https://lab.example.test/", "--max-level", "999"},
		{"katana", "-u", "https://lab.example.test/", "--level-limit", "999"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--hits-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--req-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--max-sockets", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--retry-attempts", "3"},
		{"katana", "-u", "https://lab.example.test/", "--max-crawl-urls", "100"},
		{"katana", "-u", "https://lab.example.test/", "--max-level", "3"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx",
		[]string{"httpx", "--hits-per-second999999",
			"--req-per-minute", "999999", "--max-sockets999",
			"--max-crawl-urls", "999999",
			"--retry-attempts999", "--max-level999"}, b)
	if strings.Join(rw, " ") !=
		"httpx --hits-per-second5 --req-per-minute 300 --max-sockets5 --max-crawl-urls 1000 --retry-attempts10 --max-level10" {
		t.Errorf("rewrite budget=%q, want rate/minute/par/limit/retry/depth clamp", rw)
	}
}

func TestNext52ParserSecretDataLoss(t *testing.T) {
	sec := next52Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{
		"databasePassword=MARKERVAL", "apiPassphrase=MARKERVAL",
		"privateToken=MARKERVAL", "consumerSecret=MARKERVAL",
		"tokenSecret=MARKERVAL", "sessionCookie=MARKERVAL",
		"api.key=MARKERVAL",
		"databasePassword%3DMARKERVAL",
		`"databasePassword":"MARKERVAL"`,
		"pplx-ABCDEFGHIJKLMNOPQRSTUV",
		"tvly-ABCDEFGHIJKLMNOPQRSTUV",
		"fc-ABCDEFGHIJKLMNOPQRSTUVWX",
		"sbp_ABCDEFGHIJKLMNOPQRSTUVWX",
		"re_ABCDEFGHIJKLMNOPQRSTUVWX",
		"lin_api_ABCDEFGHIJKLMNOPQRSTUV",
		"figd_ABCDEFGHIJKLMNOPQRSTUVWX",
		"sntrys_ABCDEFGHIJKLMNOPQRSTUV",
		"ntn_ABCDEFGHIJKLMNOPQRSTUVWX",
		"sk_test_ABCDEFGHIJKLMNOPQRSTUV",
		"r8_ABCDEFGHIJKLMNOPQRSTUVWX",
		"jina_ABCDEFGHIJKLMNOPQRSTUVWX",
		"e2b_ABCDEFGHIJKLMNOPQRSTUVWX",
	} {
		raw := `{"url":"https://a.example.test/x","title":` +
			fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 ||
			strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") ||
			strings.Contains(fmt.Sprint(r.Records), "ABCDEFGHIJKLMNOPQRSTUV") {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next52Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"entries":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"ip_address":"10.0.0.1"}`:                        1,
		`{"url":"https://a.example.test/x"}`:               1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	// target bare-host host hai, endpoint nahi.
	r := ParseFlowOutput("x", jf, `{"target":"a.example.test"}`)
	if len(r.Records) != 1 || r.Records[0].Kind != KindHost ||
		r.Records[0].Host != "a.example.test" {
		t.Errorf("target-host recs=%+v, want host a.example.test", r.Records)
	}
	// target URL endpoint waisa hi sach hai.
	r = ParseFlowOutput("x", jf, `{"target":"https://a.example.test/x"}`)
	if len(r.Records) != 1 || r.Records[0].Kind != KindEndpoint ||
		r.Records[0].Host != "a.example.test" {
		t.Errorf("target-url recs=%+v, want endpoint a.example.test", r.Records)
	}
	urlf := next52Auto()
	urlf.Parser = "parseURLLines"
	for raw, want := range map[string]int{
		"grpc://a.example.test/x":  1,
		"ldaps://a.example.test/x": 1,
		"dns://a.example.test/x":   1,
		"https://a.example.test/x": 1,
	} {
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != want {
			t.Errorf("url raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	port := next52Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test 443,80": 2,
		"a.example.test:443,80": 2,
		"a.example.test:99999":  0,
		"a.example.test:443":    1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}

func TestNext52CatalogRound15(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for i, tc := range []string{
		`{"version":1,"sources":["https://example.test/x?private_token=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?access_key=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?passphrase=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?auth_key=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?consumer_secret=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?api_token=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"default"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"rc"}]}`,
	} {
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("bad catalog case %d load ho gaya, want named reject", i)
		}
	}
	for i, tc := range []string{
		`{"version":1,"sources":["https://example.test/x?p=1"],"tools":[` + apt + `]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"pip","package":"foo==1"}]}`,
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

func TestNext52RegistryRuntimeParity(t *testing.T) {
	mk := func() *FlowRegistry {
		f := ToolFlow{ID: "httpx.f1", Title: "t", Phase: "hunt", Gate: "auto",
			ArgvBuilder: "httpx.liveProbe", Parser: "parseHttpxJSON",
			Consumer:      "evidence",
			Preconditions: FlowPreconditions{Signals: []string{"host.live"}}}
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
	// version_floor default/rc float: validator
	// reject, select bhi named blocked (pehle
	// dono pass/selected the, probe).
	for _, floor := range []string{"default", "rc", "DEFAULT", "RC"} {
		reg := mk()
		reg.Sets[0].VersionFloor = floor
		if err := ValidateFlowRegistry(reg, catalog); err == nil {
			t.Errorf("version_floor %q validate clean, want reject", floor)
		}
		if d := SelectFlows(reg, FlowSignals{"host.live": 1},
			SelectOptions{}); len(d) != 1 || d[0].Selected {
			t.Errorf("version_floor %q select=%+v, want named blocked", floor, d)
		}
	}
	// Exact version floor sach pass hai.
	reg := mk()
	reg.Sets[0].VersionFloor = "v1.2.3"
	if err := ValidateFlowRegistry(reg, catalog); err != nil {
		t.Errorf("version_floor v1.2.3 validate err=%v, want pass", err)
	}
	if d := SelectFlows(reg, FlowSignals{"host.live": 1},
		SelectOptions{}); len(d) != 1 || !d[0].Selected {
		t.Errorf("version_floor v1.2.3 select=%+v, want selected", d)
	}
	if err := ValidateFlowRegistry(SeedFlowRegistry(), catalog); err != nil {
		t.Errorf("seed registry err=%v, want pass", err)
	}
}
