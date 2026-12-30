package tools

// NEXT54 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-11 (account/client/app/
//     application/api/signing-password, service/
//     consumer/access/cert/pfx/redis/postgres/
//     mysql/mongo/ldap/bind-passphrase, gpg-
//     password, user/account/admin/db/database/
//     application/encryption-secret) + header
//     x-account-password/x-app-password/
//     x-user-secret/x-admin-secret/x-db-secret/
//     x-database-password/x-application-secret/
//     x-consumer-secret/x-account-secret/
//     x-encryption-secret (x-database-password
//     pehle se sach tha, probe) + URL-query/
//     quoted-body
//     user_secret/account_password/database_
//     password/admin_secret/app_secret/api_
//     password/client_password/service_password/
//     encryption_secret.
//  2. Argv budget agla roop: tasks/jobs/
//     operations/events-per-second rate, tasks/
//     jobs/operations/events-per-minute minute,
//     probes/checks/scans/tasks-per-hour hour,
//     hits/calls/probes-per-day day, max-tasks/
//     task-limit/job-limit/max-jobs/worker-pool-
//     size/max-streams/stream-limit parallel,
//     retry-times/attempt-count/max-retry-count/
//     retries-max retry, max-elements/element-
//     limit/max-nodes/node-limit expansion,
//     max-nesting-depth/nesting-depth/level-max/
//     max-recursion-level depth, dial/accept/
//     queue/wait/fetch/download-timeout, glued
//     samet.
//  3. Parser secret round-12 camelCase
//     (accountPassword/clientPassword/appPassword/
//     apiPassword/signingPassword/servicePassphrase/
//     consumerPassphrase/userSecret/accountSecret/
//     adminSecret/dbSecret/databaseSecret/
//     applicationSecret/encryptionSecret, encoded/
//     quoted parity) + provider doo_v1/dor_v1/
//     xapp/glrt/shpca/sq0idp/sq0csp/ATATT/
//     pscale_pw/bb_live/EAA (xoxe.xoxp- pehle
//     se xoxp- roop se girta tha, probe) +
//     endpoints/
//     urls/domains/subdomains object wrapper +
//     canonical_url/final_url/redirect_url/
//     origin_url + server_name/target_host/
//     remote_host/ipv4 key + pop3/imap/smtp/
//     amqps/mqtts/snmp/coap/rtmp URL (sftp/
//     tftp record value ftp:// par kata hua
//     tha, probe value) +
//     port space-space-multi/label-space-multi/
//     bracket-comma-space/paren-multi/ulta-space-
//     multi/colon-pipe/pipe-multi.
//  4. Catalog round-17: source secret query key
//     user_secret/account_password/database_
//     password/admin_secret/app_secret/api_
//     password/client_password/service_password/
//     encryption_secret + float production/live/
//     hourly/monthly/insider/early + version
//     adjacent-separator junk (v1--2/v1++2/
//     v1.-2/v1-.2/v1.+2/v1+.2/v1.2+) shared
//     exact-token helper se. Ga/final/recommended
//     float policy named baki hai.
//  5. Registry runtime parity agla roop:
//     version_floor production/live/hourly/monthly
//     float (shared map) + adjacent-separator junk
//     validator + select dono blocked (catalog
//     wala shared helper). Bina-digit token policy
//     aur duplicate-signal select pin named baki.

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext54CensusSach(t *testing.T) {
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

func next54Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext54ArgvSecretRound11(t *testing.T) {
	auto := next54Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{
		"--account-password", "--client-password",
		"--app-password", "--application-password",
		"--api-password", "--signing-password",
		"--gpg-password", "--service-passphrase",
		"--consumer-passphrase", "--access-passphrase",
		"--cert-passphrase", "--pfx-passphrase",
		"--redis-passphrase", "--postgres-passphrase",
		"--mysql-passphrase", "--mongo-passphrase",
		"--ldap-passphrase", "--bind-passphrase",
		"--user-secret", "--account-secret",
		"--admin-secret", "--db-secret",
		"--database-secret", "--application-secret",
		"--encryption-secret",
	} {
		argv := []string{"httpx", fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{
		"X-Account-Password: SECRETVAL", "X-App-Password: SECRETVAL",
		"X-User-Secret: SECRETVAL", "X-Admin-Secret: SECRETVAL",
		"X-Db-Secret: SECRETVAL", "X-Database-Password: SECRETVAL",
		"X-Application-Secret: SECRETVAL", "X-Consumer-Secret: SECRETVAL",
		"X-Account-Secret: SECRETVAL", "X-Encryption-Secret: SECRETVAL",
	} {
		argv := []string{"curl", "-H", h, "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"curl", "https://lab.example.test/x?user_secret=SECRETVAL"},
		{"curl", "https://lab.example.test/x?account_password=SECRETVAL"},
		{"curl", "https://lab.example.test/x?database_password=SECRETVAL"},
		{"curl", "https://lab.example.test/x?admin_secret=SECRETVAL"},
		{"curl", "https://lab.example.test/x?app_secret=SECRETVAL"},
		{"curl", "https://lab.example.test/x?api_password=SECRETVAL"},
		{"curl", "https://lab.example.test/x?client_password=SECRETVAL"},
		{"curl", "https://lab.example.test/x?service_password=SECRETVAL"},
		{"curl", "https://lab.example.test/x?encryption_secret=SECRETVAL"},
		{"curl", "--json", `{"user_secret":"SECRETVAL"}`, "https://lab.example.test/"},
		{"curl", "--json", `{"account_password":"SECRETVAL"}`, "https://lab.example.test/"},
		{"curl", "--json", `{"app_secret":"SECRETVAL"}`, "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--account-password", "env:ACCOUNT_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--user-secret", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}

func TestNext54ArgvBudgetRound(t *testing.T) {
	auto := next54Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--tasks-per-second", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--jobs-per-second", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--operations-per-second", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--events-per-second", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "-tasks-per-second999999"},
		{"httpx", "-u", "https://lab.example.test/", "--tasks-per-minute", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--jobs-per-minute", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--operations-per-minute", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--events-per-minute", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--probes-per-hour", "99999999"},
		{"httpx", "-u", "https://lab.example.test/", "--checks-per-hour", "99999999"},
		{"httpx", "-u", "https://lab.example.test/", "--scans-per-hour", "99999999"},
		{"httpx", "-u", "https://lab.example.test/", "--tasks-per-hour", "99999999"},
		{"httpx", "-u", "https://lab.example.test/", "--hits-per-day", "99999999"},
		{"httpx", "-u", "https://lab.example.test/", "--calls-per-day", "99999999"},
		{"httpx", "-u", "https://lab.example.test/", "--probes-per-day", "99999999"},
		{"httpx", "-u", "https://lab.example.test/", "--max-tasks", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--task-limit", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--job-limit", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--max-jobs", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--worker-pool-size", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--max-streams", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--stream-limit", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--retry-times", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--attempt-count", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--max-retry-count", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--retries-max", "999"},
		{"katana", "-u", "https://lab.example.test/", "--max-elements", "999999"},
		{"katana", "-u", "https://lab.example.test/", "--element-limit", "999999"},
		{"katana", "-u", "https://lab.example.test/", "--max-nodes", "999999"},
		{"katana", "-u", "https://lab.example.test/", "--node-limit", "999999"},
		{"katana", "-u", "https://lab.example.test/", "--max-nesting-depth", "999"},
		{"katana", "-u", "https://lab.example.test/", "--nesting-depth", "999"},
		{"katana", "-u", "https://lab.example.test/", "--level-max", "999"},
		{"katana", "-u", "https://lab.example.test/", "--max-recursion-level", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--dial-timeout", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--accept-timeout", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--queue-timeout", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--wait-timeout", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--fetch-timeout", "999999"},
		{"httpx", "-u", "https://lab.example.test/", "--download-timeout", "999999"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--tasks-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--tasks-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--probes-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--hits-per-day", "432000"},
		{"httpx", "-u", "https://lab.example.test/", "--max-tasks", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--retry-times", "3"},
		{"katana", "-u", "https://lab.example.test/", "--max-elements", "100"},
		{"katana", "-u", "https://lab.example.test/", "--nesting-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--dial-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx",
		[]string{"httpx", "--tasks-per-second999999",
			"--tasks-per-minute", "999999",
			"--probes-per-hour", "99999999",
			"--hits-per-day", "99999999", "--max-tasks999",
			"--retry-times999", "--max-elements", "999999",
			"--nesting-depth999", "--dial-timeout999999"}, b)
	if strings.Join(rw, " ") !=
		"httpx --tasks-per-second5 --tasks-per-minute 300 --probes-per-hour 18000 --hits-per-day 432000 --max-tasks5 --retry-times10 --max-elements 1000 --nesting-depth10 --dial-timeout260" {
		t.Errorf("rewrite budget=%q, want rate/minute/hour/day/par/retry/limit/depth/timeout clamp", rw)
	}
}

func TestNext54ParserSecretDataLoss(t *testing.T) {
	sec := next54Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{
		"accountPassword=MARKERVAL", "clientPassword=MARKERVAL",
		"appPassword=MARKERVAL", "apiPassword=MARKERVAL",
		"signingPassword=MARKERVAL", "servicePassphrase=MARKERVAL",
		"consumerPassphrase=MARKERVAL", "userSecret=MARKERVAL",
		"accountSecret=MARKERVAL", "adminSecret=MARKERVAL",
		"dbSecret=MARKERVAL", "databaseSecret=MARKERVAL",
		"applicationSecret=MARKERVAL", "encryptionSecret=MARKERVAL",
		"accountPassword%3DMARKERVAL",
		`"accountPassword":"MARKERVAL"`,
		"doo_v1_ABCDEFGHIJKLMNOPQRSTUVWX",
		"dor_v1_ABCDEFGHIJKLMNOPQRSTUVWX",
		"xapp-ABCDEFGHIJKLMNOPQRSTUVWX",
		"glrt-ABCDEFGHIJKLMNOPQRSTUVWX",
		"shpca_ABCDEFGHIJKLMNOPQRSTUVWX",
		"sq0idp-ABCDEFGHIJKLMNOPQRSTUVWX",
		"sq0csp-ABCDEFGHIJKLMNOPQRSTUVWX",
		"ATATTABCDEFGHIJKLMNOPQRSTUVWX",
		"pscale_pw_ABCDEFGHIJKLMNOPQRSTUV",
		"bb_live_ABCDEFGHIJKLMNOPQRSTUVWX",
		"xoxe" + ".xo" + "xp-ABCDEFGHIJKLMNOPQRSTUV",
		"EAAABCDEFGHIJKLMNOPQRSTUVWX",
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
	jf := next54Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"endpoints":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"urls":[{"url":"https://a.example.test/x"}]}`:      1,
		`{"domains":[{"host":"a.example.test"}]}`:            1,
		`{"subdomains":[{"host":"a.example.test"}]}`:         1,
		`{"canonical_url":"https://a.example.test/x"}`:       1,
		`{"final_url":"https://a.example.test/x"}`:           1,
		`{"redirect_url":"https://a.example.test/x"}`:        1,
		`{"origin_url":"https://a.example.test/x"}`:          1,
		`{"server_name":"a.example.test"}`:                   1,
		`{"target_host":"a.example.test"}`:                   1,
		`{"remote_host":"a.example.test"}`:                   1,
		`{"ipv4":"10.0.0.1"}`:                                1,
		`{"url":"https://a.example.test/x"}`:                 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next54Auto()
	urlf.Parser = "parseURLLines"
	for raw, want := range map[string]int{
		"pop3://a.example.test/x":  1,
		"imap://a.example.test/x":  1,
		"smtp://a.example.test/x":  1,
		"amqps://a.example.test/x": 1,
		"mqtts://a.example.test/x": 1,
		"tftp://a.example.test/x":  1,
		"snmp://a.example.test/x":  1,
		"coap://a.example.test/x":  1,
		"rtmp://a.example.test/x":  1,
		"sftp://a.example.test/x":  1,
		"https://a.example.test/x": 1,
	} {
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != want ||
			(want == 1 && r.Records[0].Value != raw) {
			t.Errorf("url raw=%q recs=%v, want %d full-value", raw, r.Records, want)
		}
	}
	port := next54Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test 443 80":       2,
		"a.example.test ports 443 80": 2,
		"a.example.test [443, 80]":    2,
		"a.example.test (443,80)":     2,
		"443 80 a.example.test":       2,
		"a.example.test:443|80":       2,
		"a.example.test|443,80":       2,
		"a.example.test:99999":        0,
		"a.example.test:443":          1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}

func TestNext54CatalogRound17(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for i, tc := range []string{
		`{"version":1,"sources":["https://example.test/x?user_secret=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?account_password=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?database_password=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?admin_secret=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?app_secret=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?api_password=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?client_password=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?service_password=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"sources":["https://example.test/x?encryption_secret=MARKER"],"tools":[` + apt + `]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"production"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"live"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"hourly"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"monthly"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"insider"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"early"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"v1--2"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"v1++2"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"v1.-2"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"v1-.2"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"v1.+2"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"v1+.2"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"v1.2+"}]}`,
	} {
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("bad catalog case %d load ho gaya, want named reject", i)
		}
	}
	for i, tc := range []string{
		`{"version":1,"sources":["https://example.test/x?p=1"],"tools":[` + apt + `]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"pip","package":"foo==1"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"v1.2.3"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"v1.2.3-beta.1+build.5"}]}`,
	} {
		if _, err := parseCatalog([]byte(tc)); err != nil {
			t.Errorf("sach catalog case %d err=%v, want pass", i, err)
		}
	}
	if cat, err := DefaultCatalog(); err != nil || len(cat.Tools) != 152 {
		t.Fatalf("embedded catalog err=%v tools=%v, want 152 strict-clean", err, cat)
	}
}

func TestNext54RegistryRuntimeParity(t *testing.T) {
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
	// version_floor float + adjacent-separator junk:
	// validator reject, select bhi named blocked
	// (pehle dono pass/selected the, probe sab).
	for _, floor := range []string{
		"production", "live", "hourly", "monthly",
		"PRODUCTION", "LIVE",
		"v1--2", "v1++2", "v1.-2", "v1-.2",
		"v1.+2", "v1+.2", "v1.2+",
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
	for _, floor := range []string{"v1.2.3", "1.2", "v1", "v1.2.3-beta.1+build.5", ""} {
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
