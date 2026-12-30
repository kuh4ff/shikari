package tools

// NEXT63 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-20 (sap/peoplesoft/dynamics/
//     navision/epicor/infor/kronos/ceridian/adp/
//     paycom/bamboohr/greenhouse/lever/workable/
//     bullhorn/icims/taleo/successfactors-password)
//     + header x-sap/x-peoplesoft/x-dynamics/
//     x-epicor/x-kronos/x-adp/x-greenhouse/x-taleo-
//     password + URL-query/quoted-body sap/
//     peoplesoft/dynamics/epicor/kronos/adp/
//     greenhouse/taleo/navision/infor/ceridian/
//     paycom_password.
//  2. Argv budget naye unit families: streams/
//     chunks/blocks-per-second/minute/hour/day,
//     max-chunks/chunk-limit, max-blocks/block-limit,
//     max-segments/segment-limit, tree-depth/
//     max-tree-depth, redis/postgres/kerberos/
//     mongodb-timeout, glued samet.
//  3. Parser secret round-21 camelCase (sap/
//     peoplesoft/dynamics/navision/epicor/infor/
//     kronos/ceridian/adp/paycom/bamboohr/greenhouse/
//     lever/workable/bullhorn/icims/taleo/
//     successfactorsPassword, encoded/quoted parity)
//     + provider PayPal E21AA/crates cio/JFrog AKCp/
//     Teams outlook webhook + channels/threads/
//     boards/cards/lists/labels wrapper +
//     audio/stream/archive_url + storage/backup/
//     archive_host key + afs/iris/lastfm/mid/msrps/
//     mtqp/mupdate/pop/reload URL + port label/bare
//     hash/at-sign.
//  4. Catalog round-26: source secret query key sap/
//     peoplesoft/dynamics/epicor/kronos/adp/
//     greenhouse/taleo/navision/infor/ceridian/
//     paycom_password + float beta/alpha/stable/dev/
//     canary/nightly/preview/release-phase +
//     preview/release/fast/slow/insider-stage +
//     insider-phase. Ga/final/recommended float
//     policy named baki hai.
//  5. Registry runtime parity agla roop:
//     version_floor float phase/stage roop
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

func TestNext63CensusSach(t *testing.T) {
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

func next63Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext63ArgvSecretRound20(t *testing.T) {
	auto := next63Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{
		"sap-password", "peoplesoft-password",
		"dynamics-password", "navision-password",
		"epicor-password", "infor-password",
		"kronos-password", "ceridian-password",
		"adp-password", "paycom-password",
		"bamboohr-password", "greenhouse-password",
		"lever-password", "workable-password",
		"bullhorn-password", "icims-password",
		"taleo-password", "successfactors-password",
	} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{
		"X-SAP-Password", "X-PeopleSoft-Password",
		"X-Dynamics-Password", "X-Epicor-Password",
		"X-Kronos-Password", "X-ADP-Password",
		"X-Greenhouse-Password", "X-Taleo-Password",
	} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, qq := range []string{
		"sap_password", "peoplesoft_password",
		"dynamics_password", "epicor_password",
		"kronos_password", "adp_password",
		"greenhouse_password", "taleo_password",
		"navision_password", "infor_password",
		"ceridian_password", "paycom_password",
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
		{"httpx", "--sap-password", "env:SAP_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--taleo-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}

func TestNext63ArgvBudgetRound(t *testing.T) {
	auto := next63Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--streams-per-second", "999999"},
		{"--chunks-per-second", "999999"},
		{"--blocks-per-second", "999999"},
		{"--streams-per-minute", "999999"},
		{"--chunks-per-minute", "999999"},
		{"--blocks-per-minute", "999999"},
		{"--streams-per-hour", "99999999"},
		{"--chunks-per-hour", "99999999"},
		{"--blocks-per-hour", "99999999"},
		{"--streams-per-day", "99999999"},
		{"--chunks-per-day", "99999999"},
		{"--blocks-per-day", "99999999"},
		{"--max-chunks", "999999"},
		{"--chunk-limit", "999999"},
		{"--max-blocks", "999999"},
		{"--block-limit", "999999"},
		{"--max-segments", "999999"},
		{"--segment-limit", "999999"},
		{"--tree-depth", "999"},
		{"--max-tree-depth", "999"},
		{"--redis-timeout", "999999"},
		{"--postgres-timeout", "999999"},
		{"--kerberos-timeout", "999999"},
		{"--mongodb-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--streams-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--streams-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--streams-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--streams-per-day", "432000"},
		{"katana", "-u", "https://lab.example.test/", "--max-chunks", "100"},
		{"katana", "-u", "https://lab.example.test/", "--tree-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--redis-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx",
		[]string{"httpx", "--streams-per-second999999",
			"--streams-per-minute999999",
			"--streams-per-hour", "99999999",
			"--streams-per-day", "99999999",
			"--max-chunks", "999999",
			"--tree-depth999", "--redis-timeout999999"}, b)
	if strings.Join(rw, " ") !=
		"httpx --streams-per-second5 --streams-per-minute300 --streams-per-hour 18000 --streams-per-day 432000 --max-chunks 1000 --tree-depth10 --redis-timeout260" {
		t.Errorf("rewrite budget=%q, want second/minute/hour/day/limit/depth/timeout clamp", rw)
	}
}

func TestNext63ParserSecretDataLoss(t *testing.T) {
	sec := next63Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{
		"sapPassword=MARKERVAL",
		"peoplesoftPassword=MARKERVAL",
		"dynamicsPassword=MARKERVAL",
		"navisionPassword=MARKERVAL",
		"epicorPassword=MARKERVAL",
		"inforPassword=MARKERVAL",
		"kronosPassword=MARKERVAL",
		"ceridianPassword=MARKERVAL",
		"adpPassword=MARKERVAL",
		"paycomPassword=MARKERVAL",
		"bamboohrPassword=MARKERVAL",
		"greenhousePassword=MARKERVAL",
		"leverPassword=MARKERVAL",
		"workablePassword=MARKERVAL",
		"bullhornPassword=MARKERVAL",
		"icimsPassword=MARKERVAL",
		"taleoPassword=MARKERVAL",
		"successfactorsPassword=MARKERVAL",
		"sapPassword%3DMARKERVAL",
		`"sapPassword":"MARKERVAL"`,
		"E21AAabcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
		"cioabcdefghijklmnopqrstuvwxyz012345",
		"AKCpabcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
		"outlook.office.com/webhook/11111111-2222-3333-4444-555555555555@aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/IncomingWebhook/0123456789abcdef0123456789abcdef/11111111-2222-3333-4444-555555555555",
	} {
		raw := `{"url":"https://a.example.test/x","title":` +
			fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 ||
			strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") ||
			strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next63Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"channels":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"threads":[{"url":"https://a.example.test/x"}]}`:  1,
		`{"boards":[{"url":"https://a.example.test/x"}]}`:   1,
		`{"cards":[{"url":"https://a.example.test/x"}]}`:    1,
		`{"lists":[{"url":"https://a.example.test/x"}]}`:    1,
		`{"labels":[{"url":"https://a.example.test/x"}]}`:   1,
		`{"audio_url":"https://a.example.test/x"}`:          1,
		`{"stream_url":"https://a.example.test/x"}`:         1,
		`{"archive_url":"https://a.example.test/x"}`:        1,
		`{"storage_host":"a.example.test"}`:                 1,
		`{"backup_host":"a.example.test"}`:                  1,
		`{"archive_host":"a.example.test"}`:                 1,
		`{"url":"https://a.example.test/x"}`:                1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next63Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{
		"afs", "iris", "lastfm",
		"mid", "msrps", "mtqp",
		"mupdate", "pop", "reload",
		"https",
	} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 ||
			r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next63Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test ports=443#80": 2,
		"a.example.test port=443#80":  2,
		"a.example.test 443#80":       2,
		"a.example.test ports=443@80": 2,
		"a.example.test port:443@80":  2,
		"a.example.test 443@80":       2,
		"a.example.test:99999":        0,
		"a.example.test:443":          1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}

func TestNext63CatalogRound26(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{
		"sap_password", "peoplesoft_password",
		"dynamics_password", "epicor_password",
		"kronos_password", "adp_password",
		"greenhouse_password", "taleo_password",
		"navision_password", "infor_password",
		"ceridian_password", "paycom_password",
	} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq +
			`=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want named reject", qq)
		}
	}
	for _, v := range []string{
		"beta-phase", "alpha-phase", "stable-phase",
		"dev-phase", "canary-phase", "nightly-phase",
		"preview-phase", "release-phase",
		"preview-stage", "release-stage", "fast-stage",
		"slow-stage", "insider-stage", "insider-phase",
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

func TestNext63RegistryRuntimeParity(t *testing.T) {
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
		"beta-phase", "alpha-phase", "stable-phase",
		"dev-phase", "canary-phase", "nightly-phase",
		"preview-phase", "release-phase",
		"preview-stage", "release-stage", "fast-stage",
		"slow-stage", "insider-stage", "insider-phase",
		"BETA-PHASE", "Fast-Stage",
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
