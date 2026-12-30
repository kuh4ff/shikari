package tools

// NEXT80 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit (kul 192 probe error line, census PASS):
//  1. Argv secret round-37 (meditech/athenahealth/
//     allscripts/eclinicalworks/nextgen/drchrono/kareo/
//     practicefusion/charmhealth/advancedmd/greenway/
//     azaleahealth/modmed/nextech/eyefinity/
//     compulink/sevocity/curemd-password)
//     + header x-meditech/x-athenahealth/x-allscripts/
//     x-eclinicalworks/x-nextgen/x-drchrono/x-kareo/
//     x-practicefusion-password + URL-query/quoted-body
//     meditech/athenahealth/allscripts/eclinicalworks/
//     nextgen/drchrono/kareo/practicefusion/
//     charmhealth/advancedmd/greenway/azaleahealth_password.
//  2. Argv budget naye unit families: traces/
//     spans/metrics-per-second/minute/hour/day,
//     max-orgs/org-limit/max-boards/
//     board-limit/max-feeds/feed-limit/
//     max-lists/list-limit, sitemap-depth/
//     max-sitemap-depth, honeycomb/lightstep/
//     dynatrace/appdynamics-timeout, glued samet.
//  3. Parser secret round-38 camelCase (meditech/
//     athenahealth/allscripts/eclinicalworks/nextgen/
//     drchrono/kareo/practicefusion/charmhealth/advancedmd/
//     greenway/azaleahealth/modmed/nextech/
//     eyefinity/compulink/sevocity/curemdPassword,
//     encoded/quoted parity) + provider omise-skey_test, rapyd-rak_,
//     deepl-uuid:fx, yandex-y0_, devcycle-dvc_,
//     mercadopago-TEST-, conekta-key_ roop + packs/flocks/
//     herds/swarms/colonies/troops wrapper +
//     chime/bluejeans/lifesize_url + tunnel/bridge/
//     mesh_host key + spartan/mercury/misfin/nex/
//     redstone/degen/opbnb/apechain/ronin URL + port
//     noted/jotted/scribbled/doodled/
//     sealed/carved label + noted-colon/
//     noted-ports/jotted-ports do-label.
//     (Provider roop sab fresh chune, probe
//     FAIL se sabit hoga.)
//  4. Catalog round-43: source secret query key
//     meditech/athenahealth/allscripts/eclinicalworks/
//     nextgen/drchrono/kareo/practicefusion/
//     charmhealth/advancedmd/greenway/azaleahealth_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-worker + preview/release/
//     fast/slow/insider-engine + insider-worker.
//     Ga/final/recommended float policy named baki.
//  5. Registry engine parity agla roop:
//     version_floor float worker/engine roop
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

func TestNext80CensusSach(t *testing.T) {
	generic := map[string]bool{"host.live": true, "scope.root": true, "host.resolved": true, "host.candidate": true, "endpoint.selected": true, "url.corpus": true, "port.open": true}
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
		t.Fatalf("rows=%d tools=%d specific=%d, want 406/152/145", rows, len(toolsSeen), len(specific))
	}
	var genericOnly []string
	for tool := range toolsSeen {
		if !specific[tool] {
			genericOnly = append(genericOnly, tool)
		}
	}
	sort.Strings(genericOnly)
	want := []string{"pdtm", "traceroute", "unew", "urlcrazy", "uro", "wget", "whois"}
	if strings.Join(genericOnly, ",") != strings.Join(want, ",") {
		t.Fatalf("generic-only=%v", genericOnly)
	}
	if c := CensusSeededFlows(); c.OfflineBudget != 78 || c.Auto != 274 || c.Approve != 132 || c.Manual != 37 {
		t.Fatalf("census=%+v", c)
	}
	cov := CountFlowArgvCoverage(SeedFlowRegistry(), fullFlowArgvInput())
	if cov.Built != 392 {
		t.Fatalf("built=%d gaps=%v, want 392 (NEXT116 massdns built)", cov.Built, cov.Gaps)
	}
	a := AuditFlowParsers(SeedFlowRegistry())
	if a.FlowsTotal != 443 || a.ToolsTotal != 152 || a.ParserBound != 406 {
		t.Fatalf("audit=%+v", a)
	}
}
func next80Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext80ArgvSecretRound37(t *testing.T) {
	auto := next80Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"meditech-password", "athenahealth-password", "allscripts-password", "eclinicalworks-password", "nextgen-password", "drchrono-password", "kareo-password", "practicefusion-password", "charmhealth-password", "advancedmd-password", "greenway-password", "azaleahealth-password", "modmed-password", "nextech-password", "eyefinity-password", "compulink-password", "sevocity-password", "curemd-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{"X-Meditech-Password", "X-Athenahealth-Password", "X-Allscripts-Password", "X-Eclinicalworks-Password", "X-Nextgen-Password", "X-Drchrono-Password", "X-Kareo-Password", "X-Practicefusion-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, qq := range []string{"meditech_password", "athenahealth_password", "allscripts_password", "eclinicalworks_password", "nextgen_password", "drchrono_password", "kareo_password", "practicefusion_password", "charmhealth_password", "advancedmd_password", "greenway_password", "azaleahealth_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want refuse", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--meditech-password", "env:MEDITECH_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--curemd-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext80ArgvBudgetRound(t *testing.T) {
	auto := next80Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--traces-per-second", "999999"}, {"--spans-per-second", "999999"}, {"--metrics-per-second", "999999"},
		{"--traces-per-minute", "999999"}, {"--spans-per-minute", "999999"}, {"--metrics-per-minute", "999999"},
		{"--traces-per-hour", "99999999"}, {"--spans-per-hour", "99999999"}, {"--metrics-per-hour", "99999999"},
		{"--traces-per-day", "99999999"}, {"--spans-per-day", "99999999"}, {"--metrics-per-day", "99999999"},
		{"--max-orgs", "999999"}, {"--org-limit", "999999"}, {"--max-boards", "999999"}, {"--board-limit", "999999"},
		{"--max-feeds", "999999"}, {"--feed-limit", "999999"}, {"--max-lists", "999999"}, {"--list-limit", "999999"},
		{"--sitemap-depth", "999"}, {"--max-sitemap-depth", "999"},
		{"--honeycomb-timeout", "999999"}, {"--lightstep-timeout", "999999"}, {"--dynatrace-timeout", "999999"}, {"--appdynamics-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--traces-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--traces-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--traces-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--traces-per-day", "432000"},
		{"apechain", "-u", "https://lab.example.test/", "--max-orgs", "100"},
		{"apechain", "-u", "https://lab.example.test/", "--sitemap-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--honeycomb-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--traces-per-second999999", "--traces-per-minute999999", "--traces-per-hour", "99999999", "--traces-per-day", "99999999", "--max-orgs", "999999", "--sitemap-depth999", "--honeycomb-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --traces-per-second5 --traces-per-minute300 --traces-per-hour 18000 --traces-per-day 432000 --max-orgs 1000 --sitemap-depth10 --honeycomb-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext80ParserSecretDataLoss(t *testing.T) {
	sec := next80Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"meditechPassword=MARKERVAL", "athenahealthPassword=MARKERVAL", "allscriptsPassword=MARKERVAL", "eclinicalworksPassword=MARKERVAL", "nextgenPassword=MARKERVAL", "drchronoPassword=MARKERVAL", "kareoPassword=MARKERVAL", "practicefusionPassword=MARKERVAL", "charmhealthPassword=MARKERVAL", "advancedmdPassword=MARKERVAL", "greenwayPassword=MARKERVAL", "azaleahealthPassword=MARKERVAL", "modmedPassword=MARKERVAL", "nextechPassword=MARKERVAL", "eyefinityPassword=MARKERVAL", "compulinkPassword=MARKERVAL", "sevocityPassword=MARKERVAL", "curemdPassword=MARKERVAL", "meditechPassword%3DMARKERVAL", `"meditechPassword":"MARKERVAL"`,
		"skey_test_abcdefghijklmnopqrstuvwxyz0123456789",
		"rak_abcdefghijklmnopqrstuvwxyz0123456789", "01234567-89ab-cdef-0123-456789abcdef:fx",
		"y0_AgAAAabcdefghijklmnopqrstuvwxyz0123456789", "dvc_abcdefghijklmnopqrstuvwxyz0123456789",
		"TEST-1234567890123456-123456-abcdefghijklmnopqrstuvwxyz012345-123456789", "key_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next80Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"packs":[{"url":"https://a.example.test/x"}]}`: 1, `{"flocks":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"herds":[{"url":"https://a.example.test/x"}]}`: 1, `{"swarms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"colonies":[{"url":"https://a.example.test/x"}]}`: 1, `{"troops":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"chime_url":"https://a.example.test/x"}`: 1, `{"bluejeans_url":"https://a.example.test/x"}`: 1, `{"lifesize_url":"https://a.example.test/x"}`: 1,
		`{"tunnel_host":"a.example.test"}`: 1, `{"bridge_host":"a.example.test"}`: 1, `{"mesh_host":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next80Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"spartan", "mercury", "misfin", "nex", "redstone", "degen", "opbnb", "apechain", "ronin", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next80Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test noted 443,80": 2, "a.example.test jotted 443,80": 2, "a.example.test scribbled 443,80": 2,
		"a.example.test doodled 443,80": 2, "a.example.test sealed 443,80": 2, "a.example.test carved 443,80": 2,
		"a.example.test noted: 443,80": 2, "a.example.test noted ports 443,80": 2, "a.example.test jotted ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext80CatalogRound43(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"meditech_password", "athenahealth_password", "allscripts_password", "eclinicalworks_password", "nextgen_password", "drchrono_password", "kareo_password", "practicefusion_password", "charmhealth_password", "advancedmd_password", "greenway_password", "azaleahealth_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-worker", "alpha-worker", "stable-worker", "dev-worker", "canary-worker", "nightly-worker", "preview-worker", "release-worker", "preview-engine", "release-engine", "fast-engine", "slow-engine", "insider-engine", "insider-worker"} {
		tc := `{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"` + v + `"}]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("version %q load ho gaya, want reject", v)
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
		t.Fatalf("embedded catalog err=%v tools=%v, want 152", err, cat)
	}
}
func TestNext80RegistryEngineParity(t *testing.T) {
	mk := func() *FlowRegistry {
		f := ToolFlow{ID: "httpx.f1", Title: "t", Phase: "hunt", Gate: "auto", ArgvBuilder: "httpx.liveProbe", Parser: "parseHttpxJSON", Consumer: "evidence", Preconditions: FlowPreconditions{Signals: []string{"host.live"}}}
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
	for _, floor := range []string{"beta-worker", "alpha-worker", "stable-worker", "dev-worker", "canary-worker", "nightly-worker", "preview-worker", "release-worker", "preview-engine", "release-engine", "fast-engine", "slow-engine", "insider-engine", "insider-worker", "BETA-WORKER", "Fast-Engine"} {
		reg := mk()
		reg.Sets[0].VersionFloor = floor
		if err := ValidateFlowRegistry(reg, catalog); err == nil {
			t.Errorf("version_floor %q validate clean, want reject", floor)
		}
		if d := SelectFlows(reg, FlowSignals{"host.live": 1}, SelectOptions{}); len(d) != 1 || d[0].Selected {
			t.Errorf("version_floor %q select=%+v, want blocked", floor, d)
		}
	}
	for _, floor := range []string{"v1.2.3", "1.2", "v1", "v1.2.3-beta.1+build.5", ""} {
		reg := mk()
		reg.Sets[0].VersionFloor = floor
		if err := ValidateFlowRegistry(reg, catalog); err != nil {
			t.Errorf("version_floor %q err=%v, want pass", floor, err)
		}
		if d := SelectFlows(reg, FlowSignals{"host.live": 1}, SelectOptions{}); len(d) != 1 || !d[0].Selected {
			t.Errorf("version_floor %q select=%+v, want selected", floor, d)
		}
	}
	if err := ValidateFlowRegistry(SeedFlowRegistry(), catalog); err != nil {
		t.Errorf("seed registry err=%v, want pass", err)
	}
}
