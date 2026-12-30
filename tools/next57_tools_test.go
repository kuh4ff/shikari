package tools

// NEXT57 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-14 (hotspot/pppoe/dsl/
//     broadband/captive/guest/iot/camera/dvr/nvr/
//     nas/ups/printer/voip/sip/pbx/snmp/snmpv3-
//     password) + header x-hotspot/x-camera/x-nas/
//     x-sip/x-voip/x-guest/x-iot/x-snmp-password +
//     URL-query/quoted-body hotspot/pppoe/camera/
//     dvr/nas/sip/voip/guest/iot/printer/pbx/snmp_
//     password.
//  2. Argv budget agla roop: targets/domains/
//     endpoints-per-second/minute/hour/day,
//     max-actors/actor-limit, max-columns/column-
//     limit, page-depth/max-page-depth, udp/ssh-
//     timeout, glued samet.
//  3. Parser secret round-15 camelCase (hotspot/
//     pppoe/dsl/broadband/captive/guest/iot/camera/
//     dvr/nvr/nas/ups/printer/voip/sip/pbx/snmp
//     Password, encoded/quoted parity) + provider
//     phc_/xoxe.xoxp-/google-refresh 1//0/FCM
//     APA91b/mailgun key-hex + images/videos/files/
//     documents/attachments/archives wrapper +
//     portal/dashboard/console/admin/login_url +
//     endpoint_host key + mariadb/oracle/sqlserver/
//     neo4j/bolt/couchbase/turns/stuns/h323 URL +
//     port port=/ports:-space/port-space-comma/
//     plus/amp/ports=-semicolon.
//  4. Catalog round-20: source secret query key
//     hotspot/pppoe/camera/dvr/nas/sip/voip/guest/
//     iot/printer/pbx/snmp_password + float beta/
//     alpha/stable/dev/canary/nightly/preview/
//     release-track + public/private/open/closed/
//     tech/developer-preview. Ga/final/recommended
//     float policy named baki hai.
//  5. Registry runtime parity agla roop:
//     version_floor float track/preview roop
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

func TestNext57CensusSach(t *testing.T) {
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

func next57Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext57ArgvSecretRound14(t *testing.T) {
	auto := next57Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{
		"hotspot-password", "pppoe-password", "dsl-password",
		"broadband-password", "captive-password", "guest-password",
		"iot-password", "camera-password", "dvr-password",
		"nvr-password", "nas-password", "ups-password",
		"printer-password", "voip-password", "sip-password",
		"pbx-password", "snmp-password", "snmpv3-password",
	} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{
		"X-Hotspot-Password", "X-Camera-Password", "X-Nas-Password",
		"X-Sip-Password", "X-Voip-Password", "X-Guest-Password",
		"X-Iot-Password", "X-Snmp-Password",
	} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, qq := range []string{
		"hotspot_password", "pppoe_password", "camera_password",
		"dvr_password", "nas_password", "sip_password",
		"voip_password", "guest_password", "iot_password",
		"printer_password", "pbx_password", "snmp_password",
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
		{"httpx", "--hotspot-password", "env:HOTSPOT_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--camera-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}

func TestNext57ArgvBudgetRound(t *testing.T) {
	auto := next57Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--targets-per-second", "999999"},
		{"--domains-per-second", "999999"},
		{"--endpoints-per-second", "999999"},
		{"--targets-per-minute", "999999"},
		{"--domains-per-minute", "999999"},
		{"--endpoints-per-minute", "999999"},
		{"--targets-per-hour", "99999999"},
		{"--domains-per-hour", "99999999"},
		{"--endpoints-per-hour", "99999999"},
		{"--targets-per-day", "99999999"},
		{"--domains-per-day", "99999999"},
		{"--endpoints-per-day", "99999999"},
		{"--max-actors", "999"},
		{"--actor-limit", "999"},
		{"--max-columns", "999999"},
		{"--column-limit", "999999"},
		{"--page-depth", "999"},
		{"--max-page-depth", "999"},
		{"--udp-timeout", "999999"},
		{"--ssh-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--targets-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--targets-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--targets-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--targets-per-day", "432000"},
		{"httpx", "-u", "https://lab.example.test/", "--max-actors", "5"},
		{"katana", "-u", "https://lab.example.test/", "--max-columns", "100"},
		{"katana", "-u", "https://lab.example.test/", "--page-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--udp-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx",
		[]string{"httpx", "--targets-per-second999999",
			"--targets-per-minute999999",
			"--targets-per-hour", "99999999",
			"--targets-per-day", "99999999",
			"--max-actors999", "--max-columns", "999999",
			"--page-depth999", "--udp-timeout999999"}, b)
	if strings.Join(rw, " ") !=
		"httpx --targets-per-second5 --targets-per-minute300 --targets-per-hour 18000 --targets-per-day 432000 --max-actors5 --max-columns 1000 --page-depth10 --udp-timeout260" {
		t.Errorf("rewrite budget=%q, want second/minute/hour/day/par/limit/depth/timeout clamp", rw)
	}
}

func TestNext57ParserSecretDataLoss(t *testing.T) {
	sec := next57Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{
		"hotspotPassword=MARKERVAL",
		"pppoePassword=MARKERVAL",
		"dslPassword=MARKERVAL",
		"broadbandPassword=MARKERVAL",
		"captivePassword=MARKERVAL",
		"guestPassword=MARKERVAL",
		"iotPassword=MARKERVAL",
		"cameraPassword=MARKERVAL",
		"dvrPassword=MARKERVAL",
		"nvrPassword=MARKERVAL",
		"nasPassword=MARKERVAL",
		"upsPassword=MARKERVAL",
		"printerPassword=MARKERVAL",
		"voipPassword=MARKERVAL",
		"sipPassword=MARKERVAL",
		"pbxPassword=MARKERVAL",
		"snmpPassword=MARKERVAL",
		"hotspotPassword%3DMARKERVAL",
		`"hotspotPassword":"MARKERVAL"`,
		"phc_ABCDEFGHIJKLMNOPQRSTUVWX",
		"xoxe" + ".xo" + "xp-1-ABCDEFGHIJKLMNOPQRSTUV",
		"1//0ABCDEFGHIJKLMNOPQRSTUVWX",
		"AAAA1234567:APA91bABCDEFGHIJKLMNOPQRSTUV",
		"key-" + "0123456789abcdef0123456789abcdef",
	} {
		raw := `{"url":"https://a.example.test/x","title":` +
			fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 ||
			strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") ||
			strings.Contains(fmt.Sprint(r.Records), "ABCDEFGHIJKLMNOPQRSTUV") ||
			strings.Contains(fmt.Sprint(r.Records), "0123456789abcdef0123456789abcdef") {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next57Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"images":[{"url":"https://a.example.test/x"}]}`:      1,
		`{"videos":[{"url":"https://a.example.test/x"}]}`:      1,
		`{"files":[{"url":"https://a.example.test/x"}]}`:       1,
		`{"documents":[{"url":"https://a.example.test/x"}]}`:   1,
		`{"attachments":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"archives":[{"url":"https://a.example.test/x"}]}`:    1,
		`{"portal_url":"https://a.example.test/x"}`:            1,
		`{"dashboard_url":"https://a.example.test/x"}`:         1,
		`{"console_url":"https://a.example.test/x"}`:           1,
		`{"admin_url":"https://a.example.test/x"}`:             1,
		`{"login_url":"https://a.example.test/x"}`:             1,
		`{"endpoint_host":"a.example.test"}`:                   1,
		`{"url":"https://a.example.test/x"}`:                   1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next57Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{
		"mariadb", "oracle", "sqlserver",
		"neo4j", "bolt", "couchbase",
		"turns", "stuns", "h323",
		"https",
	} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 ||
			r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next57Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test port=443,80":   2,
		"a.example.test ports: 443,80": 2,
		"a.example.test port 443,80":   2,
		"a.example.test 443+80":        2,
		"a.example.test 443&80":        2,
		"a.example.test ports=443;80":  2,
		"a.example.test:99999":         0,
		"a.example.test:443":           1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}

func TestNext57CatalogRound20(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{
		"hotspot_password", "pppoe_password", "camera_password",
		"dvr_password", "nas_password", "sip_password",
		"voip_password", "guest_password", "iot_password",
		"printer_password", "pbx_password", "snmp_password",
	} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq +
			`=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want named reject", qq)
		}
	}
	for _, v := range []string{
		"beta-track", "alpha-track", "stable-track",
		"dev-track", "canary-track", "nightly-track",
		"preview-track", "release-track", "public-preview",
		"private-preview", "open-preview", "closed-preview",
		"tech-preview", "developer-preview",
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

func TestNext57RegistryRuntimeParity(t *testing.T) {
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
		"beta-track", "alpha-track", "stable-track",
		"dev-track", "canary-track", "nightly-track",
		"preview-track", "release-track", "public-preview",
		"private-preview", "open-preview", "closed-preview",
		"tech-preview", "developer-preview", "BETA-TRACK",
		"Public-Preview",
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
