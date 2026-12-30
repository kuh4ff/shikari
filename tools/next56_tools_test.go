package tools

// NEXT56 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-13 (radius/tacacs/redis/
//     ldap-secret, kerberos/ipmi/ilo/drac/bios/
//     grub/router/firewall/switch/modem/key/vault-
//     password, snmp-community, private-key-
//     passphrase) + header x-radius-secret/
//     x-tacacs-secret/x-vault-password/x-key-
//     password/x-snmp-community/x-bios-password/
//     x-router-password/x-firewall-password +
//     URL-query/quoted-body radius_secret/
//     tacacs_secret/redis_password/ldap_password/
//     kerberos_password/vault_password/key_
//     password/snmp_community/bios_password/
//     router_password/firewall_password/ipmi_
//     password.
//  2. Argv budget agla roop: resolutions-per-
//     minute, attempts/lookups/resolutions-per-
//     hour, connections/packets/lookups/
//     resolutions/attempts-per-day, max-fibers/
//     fiber-limit, max-rows/row-limit, link-depth/
//     max-link-depth, tcp/login-timeout, glued
//     samet.
//  3. Parser secret round-14 camelCase (radius/
//     tacacsSecret, redis/ldap/kerberos/ipmi/ilo/
//     drac/bios/grub/router/firewall/switch/modem/
//     key/vaultPassword, snmpCommunity, encoded/
//     quoted parity) + provider cfut_/glcbt-/
//     telegram-bot/airtable-pat/dropbox-sl/PGP-
//     private-block + certificates/technologies/
//     banners/paths/routes/buckets wrapper +
//     root_url/home_url/api_url/service_url/
//     callback_url/dns_name key + memcached/
//     couchdb/influxdb/clickhouse/s3/gs/ipfs/
//     zookeeper/etcd URL + port paren-space/
//     semicolon/pipe-single/ports=/port:/angle.
//  4. Catalog round-19: source secret query key
//     radius/tacacs_secret + redis/ldap/kerberos/
//     vault/key/bios/router/firewall/ipmi_
//     password + snmp_community + float insiders/
//     early-access/public-beta/private-beta/open-
//     beta/closed-beta/beta-channel/alpha-channel/
//     stable-channel/dev-channel/canary-channel/
//     nightly-channel/release-channel/preview-
//     channel. Ga/final/recommended float policy
//     named baki hai.
//  5. Registry runtime parity agla roop:
//     version_floor float channel agla roop
//     (shared map, case samet) validator reject +
//     select named blocked. Bina-digit token
//     policy aur duplicate-signal select pin
//     named baki.

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext56CensusSach(t *testing.T) {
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

func next56Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext56ArgvSecretRound13(t *testing.T) {
	auto := next56Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{
		"radius-secret", "tacacs-secret", "redis-secret",
		"ldap-secret", "kerberos-password", "ipmi-password",
		"ilo-password", "drac-password", "bios-password",
		"grub-password", "router-password", "firewall-password",
		"switch-password", "modem-password", "key-password",
		"vault-password", "snmp-community", "private-key-passphrase",
	} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{
		"X-Radius-Secret", "X-Tacacs-Secret", "X-Vault-Password",
		"X-Key-Password", "X-Snmp-Community", "X-Bios-Password",
		"X-Router-Password", "X-Firewall-Password",
	} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, qq := range []string{
		"radius_secret", "tacacs_secret", "redis_password",
		"ldap_password", "kerberos_password", "vault_password",
		"key_password", "snmp_community", "bios_password",
		"router_password", "firewall_password", "ipmi_password",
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
		{"httpx", "--radius-secret", "env:RADIUS_SECRET", "-u", "https://lab.example.test/"},
		{"httpx", "--vault-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}

func TestNext56ArgvBudgetRound(t *testing.T) {
	auto := next56Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--resolutions-per-minute", "999999"},
		{"--attempts-per-hour", "99999999"},
		{"--lookups-per-hour", "99999999"},
		{"--resolutions-per-hour", "99999999"},
		{"--connections-per-day", "99999999"},
		{"--packets-per-day", "99999999"},
		{"--lookups-per-day", "99999999"},
		{"--resolutions-per-day", "99999999"},
		{"--attempts-per-day", "99999999"},
		{"--max-fibers", "999"},
		{"--fiber-limit", "999"},
		{"--max-rows", "999999"},
		{"--row-limit", "999999"},
		{"--link-depth", "999"},
		{"--max-link-depth", "999"},
		{"--tcp-timeout", "999999"},
		{"--login-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--resolutions-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--attempts-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--connections-per-day", "432000"},
		{"httpx", "-u", "https://lab.example.test/", "--max-fibers", "5"},
		{"katana", "-u", "https://lab.example.test/", "--max-rows", "100"},
		{"katana", "-u", "https://lab.example.test/", "--link-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--tcp-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx",
		[]string{"httpx", "--resolutions-per-minute999999",
			"--attempts-per-hour", "99999999",
			"--connections-per-day", "99999999",
			"--max-fibers999", "--max-rows", "999999",
			"--link-depth999", "--tcp-timeout999999"}, b)
	if strings.Join(rw, " ") !=
		"httpx --resolutions-per-minute300 --attempts-per-hour 18000 --connections-per-day 432000 --max-fibers5 --max-rows 1000 --link-depth10 --tcp-timeout260" {
		t.Errorf("rewrite budget=%q, want minute/hour/day/par/limit/depth/timeout clamp", rw)
	}
}

func TestNext56ParserSecretDataLoss(t *testing.T) {
	sec := next56Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{
		"radiusSecret=MARKERVAL",
		"tacacsSecret=MARKERVAL",
		"redisPassword=MARKERVAL",
		"ldapPassword=MARKERVAL",
		"kerberosPassword=MARKERVAL",
		"ipmiPassword=MARKERVAL",
		"iloPassword=MARKERVAL",
		"dracPassword=MARKERVAL",
		"biosPassword=MARKERVAL",
		"grubPassword=MARKERVAL",
		"routerPassword=MARKERVAL",
		"firewallPassword=MARKERVAL",
		"switchPassword=MARKERVAL",
		"modemPassword=MARKERVAL",
		"keyPassword=MARKERVAL",
		"vaultPassword=MARKERVAL",
		"snmpCommunity=MARKERVAL",
		"radiusSecret%3DMARKERVAL",
		`"radiusSecret":"MARKERVAL"`,
		"cfut_ABCDEFGHIJKLMNOPQRSTUVWX",
		"glcbt-ABCDEFGHIJKLMNOPQRSTUVWX",
		"123456789:AAABCDEFGHIJKLMNOPQRSTUVWX123456789",
		"patA"+"BCDEFGHIJKLMN.0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd",
		"sl.ABCDEFGHIJKLMNOPQRSTUVWX",
		"-----BEGIN PGP PRIVATE KEY BLOCK----- MARKERVAL",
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
	jf := next56Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"certificates":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"technologies":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"banners":[{"url":"https://a.example.test/x"}]}`:      1,
		`{"paths":[{"url":"https://a.example.test/x"}]}`:        1,
		`{"routes":[{"url":"https://a.example.test/x"}]}`:       1,
		`{"buckets":[{"url":"https://a.example.test/x"}]}`:      1,
		`{"root_url":"https://a.example.test/x"}`:               1,
		`{"home_url":"https://a.example.test/x"}`:               1,
		`{"api_url":"https://a.example.test/x"}`:                1,
		`{"service_url":"https://a.example.test/x"}`:            1,
		`{"callback_url":"https://a.example.test/x"}`:           1,
		`{"dns_name":"a.example.test"}`:                         1,
		`{"url":"https://a.example.test/x"}`:                    1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next56Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{
		"memcached", "couchdb", "influxdb",
		"clickhouse", "s3", "gs",
		"ipfs", "zookeeper", "etcd",
		"https",
	} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 ||
			r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next56Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test (443 80)":     2,
		"a.example.test 443;80":       2,
		"a.example.test 443|80":       2,
		"a.example.test ports=443,80": 2,
		"a.example.test port:443,80":  2,
		"a.example.test <443,80>":     2,
		"a.example.test:99999":        0,
		"a.example.test:443":          1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}

func TestNext56CatalogRound19(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{
		"radius_secret", "tacacs_secret", "redis_password",
		"ldap_password", "kerberos_password", "vault_password",
		"key_password", "snmp_community", "bios_password",
		"router_password", "firewall_password", "ipmi_password",
	} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq +
			`=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want named reject", qq)
		}
	}
	for _, v := range []string{
		"insiders", "early-access", "public-beta",
		"private-beta", "open-beta", "closed-beta",
		"beta-channel", "alpha-channel", "stable-channel",
		"dev-channel", "canary-channel", "nightly-channel",
		"release-channel", "preview-channel",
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

func TestNext56RegistryRuntimeParity(t *testing.T) {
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
	for _, floor := range []string{
		"insiders", "early-access", "public-beta",
		"private-beta", "open-beta", "closed-beta",
		"beta-channel", "alpha-channel", "stable-channel",
		"dev-channel", "canary-channel", "nightly-channel",
		"release-channel", "preview-channel", "INSIDERS",
		"BETA-CHANNEL",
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
