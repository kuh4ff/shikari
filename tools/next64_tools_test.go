package tools

// NEXT64 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-21 (ultipro/ukg/paylocity/
//     rippling/gusto/deel/justworks/trinet/zenefits/
//     namely/hibob/personio/factorial/xero/
//     quickbooks/lattice/peakon/cultureamp-password)
//     + header x-ultipro/x-ukg/x-paylocity/
//     x-rippling/x-gusto/x-deel/x-justworks/
//     x-trinet-password + URL-query/quoted-body
//     ultipro/ukg/paylocity/rippling/gusto/deel/
//     justworks/trinet/zenefits/namely/hibob/
//     personio_password.
//  2. Argv budget naye unit families: frames/items/
//     objects/sessions-per-second/minute/hour/day,
//     max-frames/frame-limit, max-tiles/tile-limit,
//     max-layers/layer-limit, branch-depth/
//     max-branch-depth, cassandra/elasticsearch/
//     clickhouse/influxdb-timeout, glued samet.
//  3. Parser secret round-22 camelCase (ultipro/ukg/
//     paylocity/rippling/gusto/deel/justworks/trinet/
//     zenefits/namely/hibob/personio/factorial/xero/
//     quickbooks/lattice/peakon/cultureampPassword,
//     encoded/quoted parity) + provider ClickUp
//     pk_/Typeform tfp_/Salesforce
//     00D..!/Discord bot-token roop + episodes/
//     playlists/albums/artists/tracks/folders wrapper
//     + preview/download/attachment_url +
//     image/video/file_host key + acct/cid/geo/info/
//     ipp/ipps/ni/nih/proxy URL + port label/bare
//     bang/question/equals.
//  4. Catalog round-27: source secret query key
//     ultipro/ukg/paylocity/rippling/gusto/deel/
//     justworks/trinet/zenefits/namely/hibob/
//     personio_password + float beta/alpha/stable/
//     dev/canary/nightly/preview/release-cycle +
//     preview/release/fast/slow/insider-window +
//     insider-cycle. Ga/final/recommended float
//     policy named baki hai.
//  5. Registry runtime parity agla roop:
//     version_floor float cycle/window roop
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

func TestNext64CensusSach(t *testing.T) {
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

func next64Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext64ArgvSecretRound21(t *testing.T) {
	auto := next64Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{
		"ultipro-password", "ukg-password",
		"paylocity-password", "rippling-password",
		"gusto-password", "deel-password",
		"justworks-password", "trinet-password",
		"zenefits-password", "namely-password",
		"hibob-password", "personio-password",
		"factorial-password", "xero-password",
		"quickbooks-password", "lattice-password",
		"peakon-password", "cultureamp-password",
	} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{
		"X-Ultipro-Password", "X-UKG-Password",
		"X-Paylocity-Password", "X-Rippling-Password",
		"X-Gusto-Password", "X-Deel-Password",
		"X-Justworks-Password", "X-Trinet-Password",
	} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, qq := range []string{
		"ultipro_password", "ukg_password",
		"paylocity_password", "rippling_password",
		"gusto_password", "deel_password",
		"justworks_password", "trinet_password",
		"zenefits_password", "namely_password",
		"hibob_password", "personio_password",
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
		{"httpx", "--ultipro-password", "env:ULTIPRO_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--trinet-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}

func TestNext64ArgvBudgetRound(t *testing.T) {
	auto := next64Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--frames-per-second", "999999"},
		{"--items-per-second", "999999"},
		{"--objects-per-second", "999999"},
		{"--sessions-per-second", "999999"},
		{"--frames-per-minute", "999999"},
		{"--items-per-minute", "999999"},
		{"--objects-per-minute", "999999"},
		{"--sessions-per-minute", "999999"},
		{"--frames-per-hour", "99999999"},
		{"--items-per-hour", "99999999"},
		{"--objects-per-hour", "99999999"},
		{"--sessions-per-hour", "99999999"},
		{"--frames-per-day", "99999999"},
		{"--items-per-day", "99999999"},
		{"--objects-per-day", "99999999"},
		{"--sessions-per-day", "99999999"},
		{"--max-frames", "999999"},
		{"--frame-limit", "999999"},
		{"--max-tiles", "999999"},
		{"--tile-limit", "999999"},
		{"--max-layers", "999999"},
		{"--layer-limit", "999999"},
		{"--branch-depth", "999"},
		{"--max-branch-depth", "999"},
		{"--cassandra-timeout", "999999"},
		{"--elasticsearch-timeout", "999999"},
		{"--clickhouse-timeout", "999999"},
		{"--influxdb-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--frames-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--frames-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--frames-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--frames-per-day", "432000"},
		{"katana", "-u", "https://lab.example.test/", "--max-frames", "100"},
		{"katana", "-u", "https://lab.example.test/", "--branch-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--cassandra-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx",
		[]string{"httpx", "--frames-per-second999999",
			"--frames-per-minute999999",
			"--frames-per-hour", "99999999",
			"--frames-per-day", "99999999",
			"--max-frames", "999999",
			"--branch-depth999", "--cassandra-timeout999999"}, b)
	if strings.Join(rw, " ") !=
		"httpx --frames-per-second5 --frames-per-minute300 --frames-per-hour 18000 --frames-per-day 432000 --max-frames 1000 --branch-depth10 --cassandra-timeout260" {
		t.Errorf("rewrite budget=%q, want second/minute/hour/day/limit/depth/timeout clamp", rw)
	}
}

func TestNext64ParserSecretDataLoss(t *testing.T) {
	sec := next64Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{
		"ultiproPassword=MARKERVAL",
		"ukgPassword=MARKERVAL",
		"paylocityPassword=MARKERVAL",
		"ripplingPassword=MARKERVAL",
		"gustoPassword=MARKERVAL",
		"deelPassword=MARKERVAL",
		"justworksPassword=MARKERVAL",
		"trinetPassword=MARKERVAL",
		"zenefitsPassword=MARKERVAL",
		"namelyPassword=MARKERVAL",
		"hibobPassword=MARKERVAL",
		"personioPassword=MARKERVAL",
		"factorialPassword=MARKERVAL",
		"xeroPassword=MARKERVAL",
		"quickbooksPassword=MARKERVAL",
		"latticePassword=MARKERVAL",
		"peakonPassword=MARKERVAL",
		"cultureampPassword=MARKERVAL",
		"ultiproPassword%3DMARKERVAL",
		`"ultiproPassword":"MARKERVAL"`,
		"pk_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
		"tfp_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOP",
		"00D0123456789ABC!abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ",
		"MTIz" + "NDU2" + "Nzg5MDEyMzQ1Njc4OTA.Gabcde.abcdefghijklmnopqrstuvwxyzABCDEFGHI",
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
	jf := next64Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"episodes":[{"url":"https://a.example.test/x"}]}`:  1,
		`{"playlists":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"albums":[{"url":"https://a.example.test/x"}]}`:    1,
		`{"artists":[{"url":"https://a.example.test/x"}]}`:   1,
		`{"tracks":[{"url":"https://a.example.test/x"}]}`:    1,
		`{"folders":[{"url":"https://a.example.test/x"}]}`:   1,
		`{"preview_url":"https://a.example.test/x"}`:         1,
		`{"download_url":"https://a.example.test/x"}`:        1,
		`{"attachment_url":"https://a.example.test/x"}`:      1,
		`{"image_host":"a.example.test"}`:                    1,
		`{"video_host":"a.example.test"}`:                    1,
		`{"file_host":"a.example.test"}`:                     1,
		`{"url":"https://a.example.test/x"}`:                 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next64Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{
		"acct", "cid", "geo",
		"info", "ipp", "ipps",
		"ni", "nih", "proxy",
		"https",
	} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 ||
			r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next64Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test ports=443!80": 2,
		"a.example.test port=443!80":  2,
		"a.example.test 443!80":       2,
		"a.example.test ports=443?80": 2,
		"a.example.test port:443?80":  2,
		"a.example.test 443?80":       2,
		"a.example.test ports=443=80": 2,
		"a.example.test port:443=80":  2,
		"a.example.test 443=80":       2,
		"a.example.test:99999":        0,
		"a.example.test:443":          1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}

func TestNext64CatalogRound27(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{
		"ultipro_password", "ukg_password",
		"paylocity_password", "rippling_password",
		"gusto_password", "deel_password",
		"justworks_password", "trinet_password",
		"zenefits_password", "namely_password",
		"hibob_password", "personio_password",
	} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq +
			`=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want named reject", qq)
		}
	}
	for _, v := range []string{
		"beta-cycle", "alpha-cycle", "stable-cycle",
		"dev-cycle", "canary-cycle", "nightly-cycle",
		"preview-cycle", "release-cycle",
		"preview-window", "release-window", "fast-window",
		"slow-window", "insider-window", "insider-cycle",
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

func TestNext64RegistryRuntimeParity(t *testing.T) {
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
		"beta-cycle", "alpha-cycle", "stable-cycle",
		"dev-cycle", "canary-cycle", "nightly-cycle",
		"preview-cycle", "release-cycle",
		"preview-window", "release-window", "fast-window",
		"slow-window", "insider-window", "insider-cycle",
		"BETA-CYCLE", "Fast-Window",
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
