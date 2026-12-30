package tools

// NEXT55 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-12 (vpn/proxy/mail/email/
//     wallet/system/auth/backup/disk/volume/pgp/
//     openpgp/sso-password, account/app/auth/
//     wallet/backup/disk/pgp-passphrase, master/
//     root/auth/sso/mfa/totp/otp-secret) + header
//     x-signing-secret/x-smtp-password/x-proxy-
//     password/x-login-password/x-auth-secret/
//     x-totp-secret/x-root-password/x-wallet-
//     password + URL-query/quoted-body smtp/proxy/
//     login/root/wallet/ftp/ssh/vpn/mail_password
//     + auth/totp/api/service_secret.
//  2. Argv budget agla roop: messages/connections/
//     attempts/lookups/resolutions-per-second,
//     packets/messages/connections/attempts/
//     lookups-per-minute, queries/messages/
//     connections/operations/events/jobs-per-hour,
//     checks/scans/tasks/jobs/operations/events/
//     messages/queries-per-day, max-channels/
//     channel-limit/max-handles/handle-limit/
//     concurrency-max/threads-max/workers-max/
//     max-connections-per-host/parallel-jobs/
//     max-parallel-jobs/num-jobs/job-count/task-
//     count/max-coroutines/coroutine-limit/max-
//     goroutines, max-attempt-count/max-retries-
//     count/attempts-max, max-objects/object-limit,
//     recursion-limit/max-recursion/nesting-limit/
//     max-nesting, resolve/upload/connection/send/
//     receive/probe/scan/check-timeout, glued samet.
//  3. Parser secret round-13 camelCase (webhook/
//     jwt/signing/shared/api/service/auth/totp
//     Secret, smtp/proxy/login/root/wallet/ftp/ssh/
//     vpn/mail Password, wallet/backup/disk/ssh/
//     pgp/admin/user/account/client Passphrase,
//     encoded/quoted parity) + provider tskey-api/
//     auth/client, dp.st/pt/ct, hvs/hvb, pul-,
//     bkua_, CCIPAT_, PMAK-, glsa_, NRAK/NRAA,
//     squ/sqa/sqp, ATBB, HRKU-, cfat_, ops_eyJ,
//     AGE-SECRET-KEY-1 + services/ports/
//     observations wrapper + base_url/ipv6 key +
//     rediss/mssql/cassandra/quic/stun/turn/sip/
//     sips/xmpp/irc/ircs/nfs/cifs/afp/vnc/rdp/
//     coaps/rtmps URL + port bracket-space/brace-
//     comma/slash-multi/label-colon-multi/paren-
//     comma-space/space-comma-space-multi.
//  4. Catalog round-18: source secret query key
//     webhook/cookie/auth/totp/api/service_secret
//     + smtp/proxy/login/root/wallet/ftp/ssh/vpn/
//     mail_password + float newest/recent/annual/
//     future/bleeding-edge/prerelease/candidate/
//     release-candidate + exact-token underscore/
//     v-bina-digit/wildcard-x junk shared helper
//     se. Ga/final/recommended float policy aur
//     leading-zero/4-part/numeric-prerelease
//     version shape named baki hai.
//  5. Registry runtime parity agla roop:
//     version_floor float agla roop (shared map) +
//     underscore/v-bina-digit/wildcard junk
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

func TestNext55CensusSach(t *testing.T) {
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

func next55Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext55ArgvSecretRound12(t *testing.T) {
	auto := next55Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{
		"vpn-password", "proxy-password", "mail-password",
		"email-password", "wallet-password", "system-password",
		"auth-password", "backup-password", "disk-password",
		"volume-password", "pgp-password", "openpgp-password",
		"sso-password", "account-passphrase", "app-passphrase",
		"auth-passphrase", "wallet-passphrase", "backup-passphrase",
		"disk-passphrase", "pgp-passphrase", "master-secret",
		"root-secret", "auth-secret", "sso-secret",
		"mfa-secret", "totp-secret", "otp-secret",
	} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{
		"X-Signing-Secret", "X-Smtp-Password", "X-Proxy-Password",
		"X-Login-Password", "X-Auth-Secret", "X-Totp-Secret",
		"X-Root-Password", "X-Wallet-Password",
	} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, qq := range []string{
		"smtp_password", "proxy_password", "login_password",
		"auth_secret", "totp_secret", "api_secret",
		"service_secret", "root_password", "wallet_password",
		"ftp_password", "ssh_password", "vpn_password",
		"mail_password",
	} {
		for _, argv := range [][]string{
			{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"},
			{"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"},
		} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want refuse", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--vpn-password", "env:VPN_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--totp-secret", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}

func TestNext55ArgvBudgetRound(t *testing.T) {
	auto := next55Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--messages-per-second", "999999"},
		{"--connections-per-second", "999999"},
		{"--attempts-per-second", "999999"},
		{"--lookups-per-second", "999999"},
		{"--resolutions-per-second", "999999"},
		{"--packets-per-minute", "999999"},
		{"--messages-per-minute", "999999"},
		{"--connections-per-minute", "999999"},
		{"--attempts-per-minute", "999999"},
		{"--lookups-per-minute", "999999"},
		{"--queries-per-hour", "99999999"},
		{"--messages-per-hour", "99999999"},
		{"--connections-per-hour", "99999999"},
		{"--operations-per-hour", "99999999"},
		{"--events-per-hour", "99999999"},
		{"--jobs-per-hour", "99999999"},
		{"--checks-per-day", "99999999"},
		{"--scans-per-day", "99999999"},
		{"--tasks-per-day", "99999999"},
		{"--jobs-per-day", "99999999"},
		{"--operations-per-day", "99999999"},
		{"--events-per-day", "99999999"},
		{"--messages-per-day", "99999999"},
		{"--queries-per-day", "99999999"},
		{"--max-channels", "999"},
		{"--channel-limit", "999"},
		{"--max-handles", "999"},
		{"--handle-limit", "999"},
		{"--concurrency-max", "999"},
		{"--threads-max", "999"},
		{"--workers-max", "999"},
		{"--max-connections-per-host", "999"},
		{"--parallel-jobs", "999"},
		{"--max-parallel-jobs", "999"},
		{"--num-jobs", "999"},
		{"--job-count", "999"},
		{"--task-count", "999"},
		{"--max-coroutines", "999"},
		{"--coroutine-limit", "999"},
		{"--max-goroutines", "999"},
		{"--max-attempt-count", "999"},
		{"--max-retries-count", "999"},
		{"--attempts-max", "999"},
		{"--max-objects", "999999"},
		{"--object-limit", "999999"},
		{"--recursion-limit", "999"},
		{"--max-recursion", "999"},
		{"--nesting-limit", "999"},
		{"--max-nesting", "999"},
		{"--resolve-timeout", "999999"},
		{"--upload-timeout", "999999"},
		{"--connection-timeout", "999999"},
		{"--send-timeout", "999999"},
		{"--receive-timeout", "999999"},
		{"--probe-timeout", "999999"},
		{"--scan-timeout", "999999"},
		{"--check-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--messages-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--packets-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--queries-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--checks-per-day", "432000"},
		{"httpx", "-u", "https://lab.example.test/", "--max-channels", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--max-attempt-count", "3"},
		{"katana", "-u", "https://lab.example.test/", "--max-objects", "100"},
		{"katana", "-u", "https://lab.example.test/", "--recursion-limit", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--resolve-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx",
		[]string{"httpx", "--messages-per-second999999",
			"--packets-per-minute", "999999",
			"--queries-per-hour", "99999999",
			"--checks-per-day", "99999999", "--max-channels999",
			"--max-attempt-count999", "--max-objects", "999999",
			"--recursion-limit999", "--resolve-timeout999999"}, b)
	if strings.Join(rw, " ") !=
		"httpx --messages-per-second5 --packets-per-minute 300 --queries-per-hour 18000 --checks-per-day 432000 --max-channels5 --max-attempt-count10 --max-objects 1000 --recursion-limit10 --resolve-timeout260" {
		t.Errorf("rewrite budget=%q, want rate/minute/hour/day/par/retry/limit/depth/timeout clamp", rw)
	}
}

func TestNext55ParserSecretDataLoss(t *testing.T) {
	sec := next55Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{
		"webhookSecret=MARKERVAL",
		"jwtSecret=MARKERVAL",
		"signingSecret=MARKERVAL",
		"sharedSecret=MARKERVAL",
		"smtpPassword=MARKERVAL",
		"proxyPassword=MARKERVAL",
		"loginPassword=MARKERVAL",
		"authSecret=MARKERVAL",
		"totpSecret=MARKERVAL",
		"apiSecret=MARKERVAL",
		"serviceSecret=MARKERVAL",
		"rootPassword=MARKERVAL",
		"walletPassword=MARKERVAL",
		"ftpPassword=MARKERVAL",
		"sshPassword=MARKERVAL",
		"vpnPassword=MARKERVAL",
		"mailPassword=MARKERVAL",
		"walletPassphrase=MARKERVAL",
		"backupPassphrase=MARKERVAL",
		"diskPassphrase=MARKERVAL",
		"sshPassphrase=MARKERVAL",
		"pgpPassphrase=MARKERVAL",
		"adminPassphrase=MARKERVAL",
		"userPassphrase=MARKERVAL",
		"accountPassphrase=MARKERVAL",
		"clientPassphrase=MARKERVAL",
		"webhookSecret%3DMARKERVAL",
		`"webhookSecret":"MARKERVAL"`,
		"tskey-api-ABCDEFGHIJKLMNOPQRSTUVWX",
		"tskey-auth-ABCDEFGHIJKLMNOPQRSTUVWX",
		"tskey-client-ABCDEFGHIJKLMNOPQRSTUVWX",
		"dp.st.ABCDEFGHIJKLMNOPQRSTUVWX",
		"dp.pt.ABCDEFGHIJKLMNOPQRSTUVWX",
		"dp.ct.ABCDEFGHIJKLMNOPQRSTUVWX",
		"hvs.ABCDEFGHIJKLMNOPQRSTUVWX",
		"hvb.ABCDEFGHIJKLMNOPQRSTUVWX",
		"pul-ABCDEFGHIJKLMNOPQRSTUVWX",
		"bkua_ABCDEFGHIJKLMNOPQRSTUVWX",
		"CCIPAT_ABCDEFGHIJKLMNOPQRSTUVWX",
		"PMAK-ABCDEFGHIJKLMNOPQRSTUVWX",
		"glsa_ABCDEFGHIJKLMNOPQRSTUVWX",
		"NRAK-ABCDEFGHIJKLMNOPQRSTUVWX",
		"NRAA-ABCDEFGHIJKLMNOPQRSTUVWX",
		"squ_ABCDEFGHIJKLMNOPQRSTUVWX",
		"sqa_ABCDEFGHIJKLMNOPQRSTUVWX",
		"sqp_ABCDEFGHIJKLMNOPQRSTUVWX",
		"ATBBABCDEFGHIJKLMNOPQRSTUVWX",
		"HRKU-ABCDEFGHIJKLMNOPQRSTUVWX",
		"cfat_ABCDEFGHIJKLMNOPQRSTUVWX",
		"ops_eyJABCDEFGHIJKLMNOPQRSTUVWX",
		"AGE-SECRET-KEY-1ABCDEFGHIJKLMNOPQRSTUVWX",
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
	jf := next55Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"services":[{"url":"https://a.example.test/x"}]}`:     1,
		`{"ports":[{"url":"https://a.example.test/x"}]}`:        1,
		`{"observations":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"base_url":"https://a.example.test/x"}`:               1,
		`{"ipv6":"2001:db8::1"}`:                                1,
		`{"url":"https://a.example.test/x"}`:                    1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next55Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{
		"rediss", "mssql", "cassandra",
		"quic", "stun", "turn",
		"sip", "sips", "xmpp",
		"irc", "ircs", "nfs",
		"cifs", "afp", "vnc",
		"rdp", "coaps", "rtmps",
		"https",
	} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 ||
			r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next55Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test [443 80]":     2,
		"a.example.test {443,80}":     2,
		"a.example.test 443/80":       2,
		"a.example.test ports:443,80": 2,
		"a.example.test (443, 80)":    2,
		"a.example.test 443, 80":      2,
		"a.example.test:99999":        0,
		"a.example.test:443":          1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}

func TestNext55CatalogRound18(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{
		"webhook_secret", "cookie_secret", "smtp_password",
		"proxy_password", "login_password", "auth_secret",
		"totp_secret", "api_secret", "service_secret",
		"root_password", "wallet_password", "ftp_password",
		"ssh_password", "vpn_password", "mail_password",
	} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq +
			`=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want named reject", qq)
		}
	}
	for _, v := range []string{
		"newest", "recent", "annual",
		"future", "bleeding-edge", "prerelease",
		"candidate", "release-candidate", "v1_2",
		"v1.2-alpha_beta", "v1.2+build_meta", "v.1.2",
		"v-1.2", "vv1.2", "1.2.x",
		"1.2.X",
	} {
		tc := `{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"` + v + `"}]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("version %q load ho gaya, want named reject", v)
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

func TestNext55RegistryRuntimeParity(t *testing.T) {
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
	// version_floor float agla roop + underscore/
	// v-bina-digit/wildcard junk: validator reject,
	// select bhi named blocked (pehle dono
	// pass/selected the, probe sab).
	for _, floor := range []string{
		"newest", "recent", "annual",
		"future", "bleeding-edge", "prerelease",
		"candidate", "release-candidate", "NEWEST",
		"RECENT", "v1_2", "v1.2-alpha_beta",
		"v1.2+build_meta", "v.1.2", "v-1.2",
		"vv1.2", "1.2.x", "1.2.X",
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
