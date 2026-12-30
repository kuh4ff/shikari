package tools

// NEXT65 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-22 (helpscout/groove/kayako/
//     liveagent/olark/smartsupp/userlike/kustomer/
//     gladly/tawkto/frontapp/deskpro/happyfox/
//     livechat/chatwoot/missive/reamaze/agorapulse-
//     password) + header x-helpscout/x-groove/
//     x-kayako/x-liveagent/x-olark/x-smartsupp/
//     x-userlike/x-kustomer-password + URL-query/
//     quoted-body helpscout/groove/kayako/liveagent/
//     olark/smartsupp/userlike/kustomer/gladly/
//     tawkto/frontapp/deskpro_password.
//  2. Argv budget naye unit families: cells/nodes/
//     edges/vertices-per-second/minute/hour/day,
//     max-cells/cell-limit, max-edges/edge-limit,
//     max-vertices/vertex-limit, nested-depth/
//     max-nested-depth, mariadb/sqlite/oracle/
//     mssql-timeout, glued samet.
//  3. Parser secret round-23 camelCase (helpscout/
//     groove/kayako/liveagent/olark/smartsupp/
//     userlike/kustomer/gladly/tawkto/frontapp/
//     deskpro/happyfox/livechat/chatwoot/missive/
//     reamaze/agorapulsePassword, encoded/quoted
//     parity) + provider Razorpay rzp_live_/Paddle
//     pdl_live_apikey_/Polar polar_oat_/Zoho
//     1000.hex.hex roop + seasons/genres/movies/
//     shows/games/comics wrapper + caption/subtitle/
//     poster_url + origin/edge/mirror_host key +
//     service/shttp/tip/tv/vemmi/xcon/modem/pack/
//     palm URL + port label/bare
//     backslash/paren/bracket.
//  4. Catalog round-28: source secret query key
//     helpscout/groove/kayako/liveagent/olark/
//     smartsupp/userlike/kustomer/gladly/tawkto/
//     frontapp/deskpro_password + float beta/alpha/
//     stable/dev/canary/nightly/preview/release-pool
//     + preview/release/fast/slow/insider-fleet +
//     insider-pool. Ga/final/recommended float
//     policy named baki hai.
//  5. Registry runtime parity agla roop:
//     version_floor float pool/fleet roop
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

func TestNext65CensusSach(t *testing.T) {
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

func next65Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext65ArgvSecretRound22(t *testing.T) {
	auto := next65Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{
		"helpscout-password", "groove-password",
		"kayako-password", "liveagent-password",
		"olark-password", "smartsupp-password",
		"userlike-password", "kustomer-password",
		"gladly-password", "tawkto-password",
		"frontapp-password", "deskpro-password",
		"happyfox-password", "livechat-password",
		"chatwoot-password", "missive-password",
		"reamaze-password", "agorapulse-password",
	} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{
		"X-Helpscout-Password", "X-Groove-Password",
		"X-Kayako-Password", "X-Liveagent-Password",
		"X-Olark-Password", "X-Smartsupp-Password",
		"X-Userlike-Password", "X-Kustomer-Password",
	} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, qq := range []string{
		"helpscout_password", "groove_password",
		"kayako_password", "liveagent_password",
		"olark_password", "smartsupp_password",
		"userlike_password", "kustomer_password",
		"gladly_password", "tawkto_password",
		"frontapp_password", "deskpro_password",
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
		{"httpx", "--helpscout-password", "env:HELPSCOUT_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--kustomer-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}

func TestNext65ArgvBudgetRound(t *testing.T) {
	auto := next65Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--cells-per-second", "999999"},
		{"--nodes-per-second", "999999"},
		{"--edges-per-second", "999999"},
		{"--vertices-per-second", "999999"},
		{"--cells-per-minute", "999999"},
		{"--nodes-per-minute", "999999"},
		{"--edges-per-minute", "999999"},
		{"--vertices-per-minute", "999999"},
		{"--cells-per-hour", "99999999"},
		{"--nodes-per-hour", "99999999"},
		{"--edges-per-hour", "99999999"},
		{"--vertices-per-hour", "99999999"},
		{"--cells-per-day", "99999999"},
		{"--nodes-per-day", "99999999"},
		{"--edges-per-day", "99999999"},
		{"--vertices-per-day", "99999999"},
		{"--max-cells", "999999"},
		{"--cell-limit", "999999"},
		{"--max-edges", "999999"},
		{"--edge-limit", "999999"},
		{"--max-vertices", "999999"},
		{"--vertex-limit", "999999"},
		{"--nested-depth", "999"},
		{"--max-nested-depth", "999"},
		{"--mariadb-timeout", "999999"},
		{"--sqlite-timeout", "999999"},
		{"--oracle-timeout", "999999"},
		{"--mssql-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--cells-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--cells-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--cells-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--cells-per-day", "432000"},
		{"katana", "-u", "https://lab.example.test/", "--max-cells", "100"},
		{"katana", "-u", "https://lab.example.test/", "--nested-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--mariadb-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx",
		[]string{"httpx", "--cells-per-second999999",
			"--cells-per-minute999999",
			"--cells-per-hour", "99999999",
			"--cells-per-day", "99999999",
			"--max-cells", "999999",
			"--nested-depth999", "--mariadb-timeout999999"}, b)
	if strings.Join(rw, " ") !=
		"httpx --cells-per-second5 --cells-per-minute300 --cells-per-hour 18000 --cells-per-day 432000 --max-cells 1000 --nested-depth10 --mariadb-timeout260" {
		t.Errorf("rewrite budget=%q, want second/minute/hour/day/limit/depth/timeout clamp", rw)
	}
}

func TestNext65ParserSecretDataLoss(t *testing.T) {
	sec := next65Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{
		"helpscoutPassword=MARKERVAL",
		"groovePassword=MARKERVAL",
		"kayakoPassword=MARKERVAL",
		"liveagentPassword=MARKERVAL",
		"olarkPassword=MARKERVAL",
		"smartsuppPassword=MARKERVAL",
		"userlikePassword=MARKERVAL",
		"kustomerPassword=MARKERVAL",
		"gladlyPassword=MARKERVAL",
		"tawktoPassword=MARKERVAL",
		"frontappPassword=MARKERVAL",
		"deskproPassword=MARKERVAL",
		"happyfoxPassword=MARKERVAL",
		"livechatPassword=MARKERVAL",
		"chatwootPassword=MARKERVAL",
		"missivePassword=MARKERVAL",
		"reamazePassword=MARKERVAL",
		"agorapulsePassword=MARKERVAL",
		"helpscoutPassword%3DMARKERVAL",
		`"helpscoutPassword":"MARKERVAL"`,
		"rzp_live_0123456789ABCD",
		"pdl_live_apikey_01abcXYZ0123456789abcdefghij",
		"polar_oat_abcdefghijklmnopqrstuvwxyz0123456789ABCD",
		"1000.0123456789abcdef0123456789abcdef.0123456789abcdef0123456789abcdef",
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
	jf := next65Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"seasons":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"genres":[{"url":"https://a.example.test/x"}]}`:  1,
		`{"movies":[{"url":"https://a.example.test/x"}]}`:  1,
		`{"shows":[{"url":"https://a.example.test/x"}]}`:   1,
		`{"games":[{"url":"https://a.example.test/x"}]}`:   1,
		`{"comics":[{"url":"https://a.example.test/x"}]}`:  1,
		`{"caption_url":"https://a.example.test/x"}`:       1,
		`{"subtitle_url":"https://a.example.test/x"}`:      1,
		`{"poster_url":"https://a.example.test/x"}`:        1,
		`{"origin_host":"a.example.test"}`:                 1,
		`{"edge_host":"a.example.test"}`:                   1,
		`{"mirror_host":"a.example.test"}`:                 1,
		`{"url":"https://a.example.test/x"}`:               1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next65Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{
		"service", "shttp", "tip",
		"tv", "vemmi", "xcon",
		"modem", "pack", "palm",
		"https",
	} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 ||
			r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next65Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test ports=443\\80": 2,
		"a.example.test port=443\\80":  2,
		"a.example.test 443\\80":       2,
		"a.example.test ports=443(80":  2,
		"a.example.test port:443(80":   2,
		"a.example.test 443(80":        2,
		"a.example.test ports=443[80":  2,
		"a.example.test port:443[80":   2,
		"a.example.test 443[80":        2,
		"a.example.test:99999":         0,
		"a.example.test:443":           1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}

func TestNext65CatalogRound28(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{
		"helpscout_password", "groove_password",
		"kayako_password", "liveagent_password",
		"olark_password", "smartsupp_password",
		"userlike_password", "kustomer_password",
		"gladly_password", "tawkto_password",
		"frontapp_password", "deskpro_password",
	} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq +
			`=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want named reject", qq)
		}
	}
	for _, v := range []string{
		"beta-pool", "alpha-pool", "stable-pool",
		"dev-pool", "canary-pool", "nightly-pool",
		"preview-pool", "release-pool",
		"preview-fleet", "release-fleet", "fast-fleet",
		"slow-fleet", "insider-fleet", "insider-pool",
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

func TestNext65RegistryRuntimeParity(t *testing.T) {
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
		"beta-pool", "alpha-pool", "stable-pool",
		"dev-pool", "canary-pool", "nightly-pool",
		"preview-pool", "release-pool",
		"preview-fleet", "release-fleet", "fast-fleet",
		"slow-fleet", "insider-fleet", "insider-pool",
		"BETA-POOL", "Fast-Fleet",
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
