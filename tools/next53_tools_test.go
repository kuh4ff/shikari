package tools

// NEXT53 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-10 (master-password,
//     master/admin/user/login/root/db/database-
//     passphrase, session/cookie/service-secret,
//     service-password, signing/encryption/
//     keystore/truststore/vault/wifi-passphrase,
//     wpa-password, pre-shared-key, client/user-
//     credential, oracle/mssql/mariadb/cassandra-
//     password) + header x-session-secret/
//     x-cookie-secret/x-db-password/x-admin-
//     password/x-service-token/x-client-token/
//     x-user-token/x-oauth-token/x-master-
//     password/x-service-secret + URL-query/
//     quoted-body session_secret/cookie_secret/
//     service_token/client_token/oauth_secret/
//     db_password/master_password/signing_secret/
//     encryption_key/shared_secret/webhook_secret/
//     jwt_secret. Form body roop secret=/token=/
//     password= substring se pehle se rukta tha.
//  2. Argv budget agla roop: probes/scans/checks-
//     per-second + max-tps/tps rate, probes/
//     checks/scans-per-minute minute, hits/calls-
//     per-hour hour, max-clients/client-count/
//     session-limit/max-inflight/inflight-limit,
//     tries/num-attempts retry, max-records/
//     record-limit/max-items/item-limit expansion,
//     recursion-max-depth/max-recursion-depth/
//     depth-max depth, client/upstream/backend/
//     pool-timeout, glued samet.
//  3. Parser secret round-11 camelCase
//     (masterPassword/adminPassword/dbPassword/
//     sessionSecret/cookieSecret/serviceToken/
//     clientToken/userToken/oauthToken/
//     apiCredential/accessCredential/dbPassphrase/
//     databasePassphrase/masterPassphrase/
//     wifiPassword/wpaPassphrase, encoded/quoted
//     parity) + provider nfp/rnd/ddp/pscale_tkn/
//     pcsk/tpuf/lsv2/phx/fw/gldt/glsoat/xoxe/
//     shppa/shpss/fo1 + assets/targets/links/
//     hosts object wrapper + ip/ip_addr/
//     domain_name/host_address + web_url/site_url/
//     target_url key + grpcs/ftps/imaps/pop3s/
//     smtps/kafka/nats URL + port space-;/space-|/
//     open-ports-label/colon-space/ulta-multi.
//     Dot roop, sftp scheme aur comma-space port
//     pehle se sach the (probe, dobara nahi jode).
//  4. Catalog round-16: source secret query key
//     session_secret/service_token/oauth_secret/
//     db_password/master_password/signing_secret/
//     shared_secret/jwt_secret + float develop/
//     trunk/tip/staging/qa/demo/experimental/
//     weekly/daily. Ga/final/recommended float
//     policy named baki hai.
//  5. Registry runtime parity agla roop:
//     version_floor develop/trunk/staging/qa float
//     (shared map) + exact-token shape junk
//     (v1..2/v1./v1-/dotdot-slash/v1-slash-2/
//     query/fragment/userinfo/colon/dash-start)
//     validator + select dono blocked (shared
//     helper). Bina-digit token policy aur
//     duplicate-signal select pin named baki.

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext53CensusSach(t *testing.T) {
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

func next53Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext53ArgvSecretRound10(t *testing.T) {
	auto := next53Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{
		"--master-password", "--master-passphrase",
		"--admin-passphrase", "--user-passphrase",
		"--login-passphrase", "--root-passphrase",
		"--db-passphrase", "--database-passphrase",
		"--session-secret", "--cookie-secret",
		"--service-secret", "--service-password",
		"--signing-passphrase", "--encryption-passphrase",
		"--keystore-passphrase", "--truststore-passphrase",
		"--vault-passphrase", "--wifi-passphrase",
		"--wpa-password", "--pre-shared-key",
		"--client-credential", "--user-credential",
		"--oracle-password", "--mssql-password",
		"--mariadb-password", "--cassandra-password",
	} {
		argv := []string{"httpx", fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{
		"X-Session-Secret: SECRETVAL", "X-Cookie-Secret: SECRETVAL",
		"X-Db-Password: SECRETVAL", "X-Admin-Password: SECRETVAL",
		"X-Service-Token: SECRETVAL", "X-Client-Token: SECRETVAL",
		"X-User-Token: SECRETVAL", "X-Oauth-Token: SECRETVAL",
		"X-Master-Password: SECRETVAL", "X-Service-Secret: SECRETVAL",
	} {
		argv := []string{"curl", "-H", h, "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"curl", "https://lab.example.test/x?session_secret=SECRETVAL"},
		{"curl", "https://lab.example.test/x?cookie_secret=SECRETVAL"},
		{"curl", "https://lab.example.test/x?service_token=SECRETVAL"},
		{"curl", "https://lab.example.test/x?client_token=SECRETVAL"},
		{"curl", "https://lab.example.test/x?oauth_secret=SECRETVAL"},
		{"curl", "https://lab.example.test/x?db_password=SECRETVAL"},
		{"curl", "https://lab.example.test/x?master_password=SECRETVAL"},
		{"curl", "https://lab.example.test/x?signing_secret=SECRETVAL"},
		{"curl", "https://lab.example.test/x?encryption_key=SECRETVAL"},
		{"curl", "https://lab.example.test/x?shared_secret=SECRETVAL"},
		{"curl", "https://lab.example.test/x?webhook_secret=SECRETVAL"},
		{"curl", "https://lab.example.test/x?jwt_secret=SECRETVAL"},
		{"curl", "--json", `{"session_secret":"SECRETVAL"}`, "https://lab.example.test/"},
		{"curl", "--json", `{"service_token":"SECRETVAL"}`, "https://lab.example.test/"},
		{"curl", "--json", `{"db_password":"SECRETVAL"}`, "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--master-password", "env:MASTER_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--session-secret", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}

func TestNext53ArgvBudgetRound(t *testing.T) {
	auto := next53Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--probes-per-second", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--scans-per-second", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--checks-per-second", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--max-tps", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--tps", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "-probes-per-second999999"},
		{"httpx", "-u", "https://lab.example.test/", "--probes-per-minute", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--checks-per-minute", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--scans-per-minute", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--hits-per-hour", "99999999"},
		{"httpx", "-u", "https://lab.example.test/", "--calls-per-hour", "99999999"},
		{"httpx", "-u", "https://lab.example.test/", "--max-clients", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--client-count", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--session-limit", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--max-inflight", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--inflight-limit", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--tries", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--num-attempts", "999"},
		{"katana", "-u", "https://lab.example.test/", "--max-records", "999999"},
		{"katana", "-u", "https://lab.example.test/", "--record-limit", "999999"},
		{"katana", "-u", "https://lab.example.test/", "--max-items", "999999"},
		{"katana", "-u", "https://lab.example.test/", "--item-limit", "999999"},
		{"katana", "-u", "https://lab.example.test/", "--recursion-max-depth", "999"},
		{"katana", "-u", "https://lab.example.test/", "--max-recursion-depth", "999"},
		{"katana", "-u", "https://lab.example.test/", "--depth-max", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--client-timeout", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--upstream-timeout", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--backend-timeout", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--pool-timeout", "999999"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--probes-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--probes-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--hits-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--max-clients", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--tries", "3"},
		{"katana", "-u", "https://lab.example.test/", "--max-records", "100"},
		{"katana", "-u", "https://lab.example.test/", "--depth-max", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--client-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx",
		[]string{"httpx", "--probes-per-second999999",
			"--probes-per-minute", "999999",
			"--hits-per-hour", "99999999", "--max-clients999",
			"--tries999", "--max-records", "999999",
			"--depth-max999", "--client-timeout999999"}, b)
	if strings.Join(rw, " ") !=
		"httpx --probes-per-second5 --probes-per-minute 300 --hits-per-hour 18000 --max-clients5 --tries10 --max-records 1000 --depth-max10 --client-timeout260" {
		t.Errorf("rewrite budget=%q, want rate/minute/hour/par/retry/limit/depth/timeout clamp", rw)
	}
}

func TestNext53ParserSecretDataLoss(t *testing.T) {
	sec := next53Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{
		"masterPassword=MARKERVAL", "adminPassword=MARKERVAL",
		"dbPassword=MARKERVAL", "sessionSecret=MARKERVAL",
		"cookieSecret=MARKERVAL", "serviceToken=MARKERVAL",
		"clientToken=MARKERVAL", "userToken=MARKERVAL",
		"oauthToken=MARKERVAL", "apiCredential=MARKERVAL",
		"accessCredential=MARKERVAL", "dbPassphrase=MARKERVAL",
		"databasePassphrase=MARKERVAL", "masterPassphrase=MARKERVAL",
		"wifiPassword=MARKERVAL", "wpaPassphrase=MARKERVAL",
		"masterPassword%3DMARKERVAL",
		`"masterPassword":"MARKERVAL"`,
		"nfp_ABCDEFGHIJKLMNOPQRSTUVWX",
		"rnd_ABCDEFGHIJKLMNOPQRSTUVWX",
		"ddp_ABCDEFGHIJKLMNOPQRSTUVWX",
		"pscale_tkn_ABCDEFGHIJKLMNOPQRSTUV",
		"pcsk_ABCDEFGHIJKLMNOPQRSTUVWX",
		"tpuf_ABCDEFGHIJKLMNOPQRSTUVWX",
		"lsv2_ABCDEFGHIJKLMNOPQRSTUVWX",
		"phx_ABCDEFGHIJKLMNOPQRSTUVWX",
		"fw_ABCDEFGHIJKLMNOPQRSTUVWX",
		"gldt-ABCDEFGHIJKLMNOPQRSTUVWX",
		"glsoat-ABCDEFGHIJKLMNOPQRSTUV",
		"xoxe"+"-ABCDEFGHIJKLMNOPQRSTUVWX",
		"shppa_ABCDEFGHIJKLMNOPQRSTUVWX",
		"shpss_ABCDEFGHIJKLMNOPQRSTUVWX",
		"fo1_ABCDEFGHIJKLMNOPQRSTUVWX",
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
	jf := next53Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"assets":[{"url":"https://a.example.test/x"}]}`:  1,
		`{"targets":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"links":[{"url":"https://a.example.test/x"}]}`:   1,
		`{"hosts":[{"host":"a.example.test"}]}`:            1,
		`{"ip":"10.0.0.1"}`:                                1,
		`{"ip_addr":"10.0.0.1"}`:                           1,
		`{"web_url":"https://a.example.test/x"}`:           1,
		`{"site_url":"https://a.example.test/x"}`:          1,
		`{"target_url":"https://a.example.test/x"}`:        1,
		`{"domain_name":"a.example.test"}`:                 1,
		`{"host_address":"a.example.test"}`:                1,
		`{"url":"https://a.example.test/x"}`:               1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next53Auto()
	urlf.Parser = "parseURLLines"
	for raw, want := range map[string]int{
		"grpcs://a.example.test/x": 1,
		"ftps://a.example.test/x":  1,
		"imaps://a.example.test/x": 1,
		"pop3s://a.example.test/x": 1,
		"smtps://a.example.test/x": 1,
		"kafka://a.example.test/x": 1,
		"nats://a.example.test/x":  1,
		"https://a.example.test/x": 1,
	} {
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != want {
			t.Errorf("url raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	port := next53Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test 443;80":             2,
		"a.example.test 443|80":             2,
		"a.example.test open ports: 443,80": 2,
		"a.example.test:443 80":             2,
		"443,80 a.example.test":             2,
		"a.example.test:443, 80":            2,
		"a.example.test:99999":              0,
		"a.example.test:443":                1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}

func TestNext53CatalogRound16(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for i, tc := range []string{
		`{"version":1,"sources":["https://example.test/x?session_secret=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?service_token=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?oauth_secret=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?db_password=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?master_password=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?signing_secret=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?shared_secret=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?jwt_secret=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"develop"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"trunk"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"tip"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"staging"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"qa"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"demo"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"experimental"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"weekly"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"daily"}]}`,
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

func TestNext53RegistryRuntimeParity(t *testing.T) {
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
	// version_floor float + exact-token shape junk:
	// validator reject, select bhi named blocked
	// (pehle dono pass/selected the, probe sab).
	for _, floor := range []string{
		"develop", "trunk", "staging", "qa",
		"DEVELOP", "STAGING",
		"v1..2", "v1.", "v1-", "../evil", "v1/2",
		"v1?x=1", "v1#x", "v1@x", "v1:x", "-v1",
	} {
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
	for _, floor := range []string{"v1.2.3", "1.2", "v1", ""} {
		reg := mk()
		reg.Sets[0].VersionFloor = floor
		if err := ValidateFlowRegistry(reg, catalog); err != nil {
			t.Errorf("version_floor %q validate err=%v, want pass", floor, err)
		}
		if d := SelectFlows(reg, FlowSignals{"host.live": 1},
			SelectOptions{}); len(d) != 1 || !d[0].Selected {
			t.Errorf("version_floor %q select=%+v, want selected", floor, d)
		}
	}
	if err := ValidateFlowRegistry(SeedFlowRegistry(), catalog); err != nil {
		t.Errorf("seed registry err=%v, want pass", err)
	}
}
