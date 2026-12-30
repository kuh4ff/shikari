package tools

// NEXT79 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit (kul 192 probe error line, census PASS):
//  1. Argv secret round-36 (guidewire/duckcreek/
//     sapiens/majesco/insurity/ventiv/riskonnect/
//     origami/verisk/chubb/hartford/
//     progressive/geico/allstate/nationwide/
//     statefarm/frankenmuth/westfield-password)
//     + header x-guidewire/x-duckcreek/x-sapiens/
//     x-majesco/x-insurity/x-ventiv/x-riskonnect/
//     x-origami-password + URL-query/quoted-body
//     guidewire/duckcreek/sapiens/majesco/
//     insurity/ventiv/riskonnect/origami/
//     verisk/chubb/hartford/progressive_password.
//  2. Argv budget naye unit families: datagrams/
//     epochs/ticks-per-second/minute/hour/day,
//     max-workspaces/workspace-limit/max-projects/
//     project-limit/max-teams/team-limit/
//     max-users/user-limit, spider-depth/
//     max-spider-depth, grafana/kibana/
//     splunk/datadog-timeout, glued samet.
//  3. Parser secret round-37 camelCase (guidewire/
//     duckcreek/sapiens/majesco/insurity/
//     ventiv/riskonnect/origami/verisk/chubb/
//     hartford/progressive/geico/allstate/
//     nationwide/statefarm/frankenmuth/westfieldPassword,
//     encoded/quoted parity) + provider digitalocean-do.o1_, alibaba-LTAI,
//     tencent-AKID, bitbucket-ATCTT3, plaid-
//     access-production/access-sandbox, revolut-
//     oa_prod roop (rzp_live/rzp_test/sk_sbox/
//     hvs./rk_live probe me pehle se redacted the, swap) + lodges/tribes/
//     clans/sects/factions/parties wrapper +
//     webex/gotomeeting/whereby_url + console/workspace/
//     dashboard_host key + efinity/hydradx/statemine/zeitgeist/
//     subsocial/crust/basilisk/picasso/integritee URL + port
//     drafted/traced/rendered/inked/
//     etched/penned label + drafted-colon/
//     drafted-ports/traced-ports do-label.
//     (Provider roop sab fresh chune, probe
//     FAIL se sabit hoga.)
//  4. Catalog round-42: source secret query key
//     guidewire/duckcreek/sapiens/majesco/
//     insurity/ventiv/riskonnect/origami/
//     verisk/chubb/hartford/progressive_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-daemon + preview/release/
//     fast/slow/insider-service + insider-daemon.
//     Ga/final/recommended float policy named baki.
//  5. Registry service parity agla roop:
//     version_floor float daemon/service roop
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

func TestNext79CensusSach(t *testing.T) {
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
func next79Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext79ArgvSecretRound36(t *testing.T) {
	auto := next79Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"guidewire-password", "duckcreek-password", "sapiens-password", "majesco-password", "insurity-password", "ventiv-password", "riskonnect-password", "origami-password", "verisk-password", "chubb-password", "hartford-password", "progressive-password", "geico-password", "allstate-password", "nationwide-password", "statefarm-password", "frankenmuth-password", "westfield-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{"X-Guidewire-Password", "X-Duckcreek-Password", "X-Sapiens-Password", "X-Majesco-Password", "X-Insurity-Password", "X-Ventiv-Password", "X-Riskonnect-Password", "X-Origami-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, qq := range []string{"guidewire_password", "duckcreek_password", "sapiens_password", "majesco_password", "insurity_password", "ventiv_password", "riskonnect_password", "origami_password", "verisk_password", "chubb_password", "hartford_password", "progressive_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want refuse", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--guidewire-password", "env:GUIDEWIRE_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--westfield-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext79ArgvBudgetRound(t *testing.T) {
	auto := next79Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--datagrams-per-second", "999999"}, {"--epochs-per-second", "999999"}, {"--ticks-per-second", "999999"},
		{"--datagrams-per-minute", "999999"}, {"--epochs-per-minute", "999999"}, {"--ticks-per-minute", "999999"},
		{"--datagrams-per-hour", "99999999"}, {"--epochs-per-hour", "99999999"}, {"--ticks-per-hour", "99999999"},
		{"--datagrams-per-day", "99999999"}, {"--epochs-per-day", "99999999"}, {"--ticks-per-day", "99999999"},
		{"--max-workspaces", "999999"}, {"--workspace-limit", "999999"}, {"--max-projects", "999999"}, {"--project-limit", "999999"},
		{"--max-teams", "999999"}, {"--team-limit", "999999"}, {"--max-users", "999999"}, {"--user-limit", "999999"},
		{"--spider-depth", "999"}, {"--max-spider-depth", "999"},
		{"--grafana-timeout", "999999"}, {"--kibana-timeout", "999999"}, {"--splunk-timeout", "999999"}, {"--datadog-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--datagrams-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--datagrams-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--datagrams-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--datagrams-per-day", "432000"},
		{"picasso", "-u", "https://lab.example.test/", "--max-workspaces", "100"},
		{"picasso", "-u", "https://lab.example.test/", "--spider-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--grafana-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--datagrams-per-second999999", "--datagrams-per-minute999999", "--datagrams-per-hour", "99999999", "--datagrams-per-day", "99999999", "--max-workspaces", "999999", "--spider-depth999", "--grafana-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --datagrams-per-second5 --datagrams-per-minute300 --datagrams-per-hour 18000 --datagrams-per-day 432000 --max-workspaces 1000 --spider-depth10 --grafana-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext79ParserSecretDataLoss(t *testing.T) {
	sec := next79Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"guidewirePassword=MARKERVAL", "duckcreekPassword=MARKERVAL", "sapiensPassword=MARKERVAL", "majescoPassword=MARKERVAL", "insurityPassword=MARKERVAL", "ventivPassword=MARKERVAL", "riskonnectPassword=MARKERVAL", "origamiPassword=MARKERVAL", "veriskPassword=MARKERVAL", "chubbPassword=MARKERVAL", "hartfordPassword=MARKERVAL", "progressivePassword=MARKERVAL", "geicoPassword=MARKERVAL", "allstatePassword=MARKERVAL", "nationwidePassword=MARKERVAL", "statefarmPassword=MARKERVAL", "frankenmuthPassword=MARKERVAL", "westfieldPassword=MARKERVAL", "guidewirePassword%3DMARKERVAL", `"guidewirePassword":"MARKERVAL"`,
		"do.o1_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"LTAI5tAbCdEfGhIjKlMnOpQr", "AKID"+"AbCdEfGhIjKlMnOpQrStUvWxYz012345",
		"ATCTT3xFfGN0AbCdEfGhIjKlMnOpQrStUvWxYz0123456789", "access-production-01234567-89ab-cdef-0123-456789abcdef",
		"access-sandbox-01234567-89ab-cdef-0123-456789abcdef", "oa_prod_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next79Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"lodges":[{"url":"https://a.example.test/x"}]}`: 1, `{"tribes":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"clans":[{"url":"https://a.example.test/x"}]}`: 1, `{"sects":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"factions":[{"url":"https://a.example.test/x"}]}`: 1, `{"parties":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"webex_url":"https://a.example.test/x"}`: 1, `{"gotomeeting_url":"https://a.example.test/x"}`: 1, `{"whereby_url":"https://a.example.test/x"}`: 1,
		`{"console_host":"a.example.test"}`: 1, `{"workspace_host":"a.example.test"}`: 1, `{"dashboard_host":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next79Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"efinity", "hydradx", "statemine", "zeitgeist", "subsocial", "crust", "basilisk", "picasso", "integritee", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next79Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test drafted 443,80": 2, "a.example.test traced 443,80": 2, "a.example.test rendered 443,80": 2,
		"a.example.test inked 443,80": 2, "a.example.test etched 443,80": 2, "a.example.test penned 443,80": 2,
		"a.example.test drafted: 443,80": 2, "a.example.test drafted ports 443,80": 2, "a.example.test traced ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext79CatalogRound42(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"guidewire_password", "duckcreek_password", "sapiens_password", "majesco_password", "insurity_password", "ventiv_password", "riskonnect_password", "origami_password", "verisk_password", "chubb_password", "hartford_password", "progressive_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-daemon", "alpha-daemon", "stable-daemon", "dev-daemon", "canary-daemon", "nightly-daemon", "preview-daemon", "release-daemon", "preview-service", "release-service", "fast-service", "slow-service", "insider-service", "insider-daemon"} {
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
func TestNext79RegistryServiceParity(t *testing.T) {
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
	for _, floor := range []string{"beta-daemon", "alpha-daemon", "stable-daemon", "dev-daemon", "canary-daemon", "nightly-daemon", "preview-daemon", "release-daemon", "preview-service", "release-service", "fast-service", "slow-service", "insider-service", "insider-daemon", "BETA-DAEMON", "Fast-Service"} {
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
