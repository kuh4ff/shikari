package tools

// NEXT92 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-49 (essiloroptical/luxotticaoptical/
//     hoyaoptical/seikooptical/nikonoptical/
//     rodenstockoptical/shamiroptical/variluxoptical/
//     crizaloptical/transitionsoptical/oakleyoptical/
//     raybanoptical/persoloptical/vogueoptical/armanioptical/
//     pradaoptical/guccioptical/versaceoptical-password)
//     + header x-essiloroptical/x-luxotticaoptical/x-hoyaoptical/
//     x-seikooptical/x-nikonoptical/
//     x-rodenstockoptical/x-shamiroptical/x-variluxoptical-
//     password + URL-query/quoted-body essiloroptical/
//     luxotticaoptical/hoyaoptical/seikooptical/
//     nikonoptical/rodenstockoptical/shamiroptical/
//     variluxoptical/crizaloptical/transitionsoptical/oakleyoptical/
//     raybanoptical_password.
//  2. Argv budget naye unit families: blinks/
//     winks/glances-per-second/minute/hour/day,
//     max-posters/poster-limit/max-flyers/
//     flyer-limit/max-banners/banner-limit/
//     max-placards/placard-limit, runbook-depth/
//     max-runbook-depth, falco/tetragon/
//     kyverno/gatekeeper-timeout, glued samet.
//  3. Parser secret round-50 camelCase (essiloroptical/
//     luxotticaoptical/hoyaoptical/seikooptical/
//     nikonoptical/rodenstockoptical/shamiroptical/
//     variluxoptical/crizaloptical/transitionsoptical/oakleyoptical/
//     raybanoptical/persoloptical/vogueoptical/armanioptical/
//     pradaoptical/guccioptical/versaceopticalPassword,
//     encoded/quoted parity) + provider ls8__,
//     EAACEdEose0cBH, xoxe-8-, IGQVH, akae7-,
//     configcat-sdk-11/, mercury_preview_ roop +
//     mansards/gambrels/lintels/mullions/
//     transoms/casements wrapper + courtyard/pergola/
//     gazebo_url + watchtower/gatehouse/
//     barbican_hostname key + hemichain/
//     katanachain/megaethchain/unichainchain/
//     velachain/novachain/aurorachain/coronachain/
//     lumenchain URL + port mantled/cowled/
//     bonneted/lidded/topped/crowned label +
//     mantled-colon/mantled-ports/cowled-ports
//     do-label.
//  4. Catalog round-55: source secret query key
//     essiloroptical/luxotticaoptical/hoyaoptical/seikooptical/
//     nikonoptical/rodenstockoptical/shamiroptical/
//     variluxoptical/crizaloptical/transitionsoptical/oakleyoptical/
//     raybanoptical_password + float beta/alpha/
//     stable/dev/canary/nightly/preview/release-equinox
//     + preview/release/fast/slow/insider-zenith +
//     insider-equinox. Ga/final/recommended float
//     policy named baki.
//  5. Registry version_floor parity agla roop:
//     float equinox/zenith roop (shared map, case samet)
//     validator reject + select named blocked.
//     Bina-digit token policy aur duplicate-signal
//     select pin named baki.
import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext92CensusSach(t *testing.T) {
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
func next92Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext92ArgvSecretRound49(t *testing.T) {
	auto := next92Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"essiloroptical-password", "luxotticaoptical-password", "hoyaoptical-password", "seikooptical-password", "nikonoptical-password", "rodenstockoptical-password", "shamiroptical-password", "variluxoptical-password", "crizaloptical-password", "transitionsoptical-password", "oakleyoptical-password", "raybanoptical-password", "persoloptical-password", "vogueoptical-password", "armanioptical-password", "pradaoptical-password", "guccioptical-password", "versaceoptical-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Essiloroptical-Password", "X-Luxotticaoptical-Password", "X-Hoyaoptical-Password", "X-Seikooptical-Password", "X-Nikonoptical-Password", "X-Rodenstockoptical-Password", "X-Shamiroptical-Password", "X-Variluxoptical-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"essiloroptical_password", "luxotticaoptical_password", "hoyaoptical_password", "seikooptical_password", "nikonoptical_password", "rodenstockoptical_password", "shamiroptical_password", "variluxoptical_password", "crizaloptical_password", "transitionsoptical_password", "oakleyoptical_password", "raybanoptical_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--essiloroptical-password", "env:ESSILOROPTICAL_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--versaceoptical-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext92ArgvBudgetRound(t *testing.T) {
	auto := next92Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--blinks-per-second", "999999"},
		{"--winks-per-second", "999999"},
		{"--glances-per-second", "999999"},
		{"--blinks-per-minute", "999999"},
		{"--winks-per-minute", "999999"},
		{"--glances-per-minute", "999999"},
		{"--blinks-per-hour", "99999999"},
		{"--winks-per-hour", "99999999"},
		{"--glances-per-hour", "99999999"},
		{"--blinks-per-day", "99999999"},
		{"--winks-per-day", "99999999"},
		{"--glances-per-day", "99999999"},
		{"--max-posters", "999999"},
		{"--poster-limit", "999999"},
		{"--max-flyers", "999999"},
		{"--flyer-limit", "999999"},
		{"--max-banners", "999999"},
		{"--banner-limit", "999999"},
		{"--max-placards", "999999"},
		{"--placard-limit", "999999"},
		{"--runbook-depth", "999"},
		{"--max-runbook-depth", "999"},
		{"--falco-timeout", "999999"},
		{"--tetragon-timeout", "999999"},
		{"--kyverno-timeout", "999999"},
		{"--gatekeeper-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--blinks-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--blinks-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--blinks-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--blinks-per-day", "432000"},
		{"hemichain", "-u", "https://lab.example.test/", "--max-posters", "100"},
		{"hemichain", "-u", "https://lab.example.test/", "--runbook-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--falco-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--blinks-per-second999999", "--blinks-per-minute999999", "--blinks-per-hour", "99999999", "--blinks-per-day", "99999999", "--max-posters", "999999", "--runbook-depth999", "--falco-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --blinks-per-second5 --blinks-per-minute300 --blinks-per-hour 18000 --blinks-per-day 432000 --max-posters 1000 --runbook-depth10 --falco-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext92ParserSecretDataLoss(t *testing.T) {
	sec := next92Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"essiloropticalPassword=MARKERVAL", "luxotticaopticalPassword=MARKERVAL", "hoyaopticalPassword=MARKERVAL", "seikoopticalPassword=MARKERVAL", "nikonopticalPassword=MARKERVAL", "rodenstockopticalPassword=MARKERVAL", "shamiropticalPassword=MARKERVAL", "variluxopticalPassword=MARKERVAL", "crizalopticalPassword=MARKERVAL", "transitionsopticalPassword=MARKERVAL", "oakleyopticalPassword=MARKERVAL", "raybanopticalPassword=MARKERVAL", "persolopticalPassword=MARKERVAL", "vogueopticalPassword=MARKERVAL", "armaniopticalPassword=MARKERVAL", "pradaopticalPassword=MARKERVAL", "gucciopticalPassword=MARKERVAL", "versaceopticalPassword=MARKERVAL", "essiloropticalPassword%3DMARKERVAL", "\"essiloropticalPassword\":\"MARKERVAL\"", "ls8__abcdefghijklmnopqrstuvwxyz0123456789abcd", "EAACEdEose0cBHabcdefghijklmnopqrstuvwxyz0123456789", "xoxe"+"-8-abcdefghijklmnopqrstuvwxyz0123456789abcd", "IGQVHabcdefghijklmnopqrstuvwxyz0123456789", "akae7-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz", "configcat-sdk-11/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "mercury_preview_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next92Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"mansards":[{"url":"https://a.example.test/x"}]}`: 1, `{"gambrels":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"lintels":[{"url":"https://a.example.test/x"}]}`: 1, `{"mullions":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"transoms":[{"url":"https://a.example.test/x"}]}`: 1, `{"casements":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"courtyard_url":"https://a.example.test/x"}`: 1, `{"pergola_url":"https://a.example.test/x"}`: 1, `{"gazebo_url":"https://a.example.test/x"}`: 1,
		`{"watchtower_hostname":"a.example.test"}`: 1, `{"gatehouse_hostname":"a.example.test"}`: 1, `{"barbican_hostname":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next92Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"hemichain", "katanachain", "megaethchain", "unichainchain", "velachain", "novachain", "aurorachain", "coronachain", "lumenchain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next92Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test mantled 443,80": 2, "a.example.test cowled 443,80": 2, "a.example.test bonneted 443,80": 2,
		"a.example.test lidded 443,80": 2, "a.example.test topped 443,80": 2, "a.example.test crowned 443,80": 2,
		"a.example.test mantled: 443,80": 2, "a.example.test mantled ports 443,80": 2, "a.example.test cowled ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext92CatalogRound55(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"essiloroptical_password", "luxotticaoptical_password", "hoyaoptical_password", "seikooptical_password", "nikonoptical_password", "rodenstockoptical_password", "shamiroptical_password", "variluxoptical_password", "crizaloptical_password", "transitionsoptical_password", "oakleyoptical_password", "raybanoptical_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-equinox", "alpha-equinox", "stable-equinox", "dev-equinox", "canary-equinox", "nightly-equinox", "preview-equinox", "release-equinox", "preview-zenith", "release-zenith", "fast-zenith", "slow-zenith", "insider-zenith", "insider-equinox"} {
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
func TestNext92RegistryEquinoxZenithParity(t *testing.T) {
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
	for _, floor := range []string{"beta-equinox", "alpha-equinox", "stable-equinox", "dev-equinox", "canary-equinox", "nightly-equinox", "preview-equinox", "release-equinox", "preview-zenith", "release-zenith", "fast-zenith", "slow-zenith", "insider-zenith", "insider-equinox", "BETA-EQUINOX", "Fast-Zenith"} {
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
