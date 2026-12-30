package tools

// NEXT107 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-64 (maytagsmartwasher/
//     speedqueensmartwasher/mideasmartwasher/
//     insigniasmartwasher/danbysmartwasher/
//     avantismartwasher/magicchefsmartwasher/
//     cosorismartwasher/hamiltonbeachsmartwasher/
//     blackdeckersmartwasher/ostersmartwasher/
//     sunbeamsmartwasher/farberwaresmartwasher/
//     prestosmartwasher/proctorsmartwasher/
//     russellhobbssmartwasher/tefalsmartwasher/
//     rowentasmartwasher-password) + header
//     x-maytagsmartwasher/x-speedqueensmartwasher/
//     x-mideasmartwasher/x-insigniasmartwasher/
//     x-danbysmartwasher/x-avantismartwasher/
//     x-magicchefsmartwasher/x-cosorismartwasher-
//     password + URL-query/quoted-body
//     maytagsmartwasher/speedqueensmartwasher/
//     mideasmartwasher/insigniasmartwasher/
//     danbysmartwasher/avantismartwasher/
//     magicchefsmartwasher/cosorismartwasher/
//     hamiltonbeachsmartwasher/blackdeckersmartwasher/
//     ostersmartwasher/sunbeamsmartwasher_password.
//  2. Argv budget naye unit families: cackles/
//     guffaws/snickers-per-second/minute/hour/day,
//     max-beryls/beryl-limit/max-quartzes/
//     quartz-limit/max-feldspars/feldspar-limit/
//     max-micas/mica-limit, canyon-depth/
//     max-canyon-depth, replit/glitch/
//     railway/render-timeout, glued samet.
//  3. Parser secret round-65 camelCase
//     (maytagsmartwasher/speedqueensmartwasher/
//     mideasmartwasher/insigniasmartwasher/
//     danbysmartwasher/avantismartwasher/
//     magicchefsmartwasher/cosorismartwasher/
//     hamiltonbeachsmartwasher/blackdeckersmartwasher/
//     ostersmartwasher/sunbeamsmartwasher/
//     farberwaresmartwasher/prestosmartwasher/
//     proctorsmartwasher/russellhobbssmartwasher/
//     tefalsmartwasher/rowentasmartwasherPassword,
//     encoded/quoted parity) + provider qz20__,
//     EAACEdEose0cBX, xoxe-23-, IGQVX, akae22-,
//     configcat-sdk-26/, ceres_eta_ roop +
//     darkrooms/kitchens/hallways/stairwells/basements/
//     butteries wrapper + temple/chapel/shrine_url
//     + inlet/harbour/breakwater_hostname key +
//     amazonitechain/chalcedonychain/corundumchain/
//     actinolitechain/aegirinechain/aenigmatitechain/
//     agarditechain/aguilaritechain/aikinitechain URL +
//     port featherstitched/herringboned/blanketstitched/slipstitched/
//     whipstitched/zigzagged label + featherstitched-colon/
//     featherstitched-ports/herringboned-ports do-label.
//  4. Catalog round-70: source secret query key
//     maytagsmartwasher/speedqueensmartwasher/
//     mideasmartwasher/insigniasmartwasher/
//     danbysmartwasher/avantismartwasher/
//     magicchefsmartwasher/cosorismartwasher/
//     hamiltonbeachsmartwasher/blackdeckersmartwasher/
//     ostersmartwasher/sunbeamsmartwasher_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-tempest + preview/release/fast/
//     slow/insider-squall + insider-tempest.
//     Ga/final/recommended float policy named baki.
//  5. Registry version_floor parity agla roop:
//     float tempest/squall roop (shared map, case
//     samet) validator reject + select named
//     blocked. Bina-digit token policy aur
//     duplicate-signal select pin named baki.
import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext107CensusSach(t *testing.T) {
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
func next107Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext107ArgvSecretRound64(t *testing.T) {
	auto := next107Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"maytagsmartwasher-password", "speedqueensmartwasher-password", "mideasmartwasher-password", "insigniasmartwasher-password", "danbysmartwasher-password", "avantismartwasher-password", "magicchefsmartwasher-password", "cosorismartwasher-password", "hamiltonbeachsmartwasher-password", "blackdeckersmartwasher-password", "ostersmartwasher-password", "sunbeamsmartwasher-password", "farberwaresmartwasher-password", "prestosmartwasher-password", "proctorsmartwasher-password", "russellhobbssmartwasher-password", "tefalsmartwasher-password", "rowentasmartwasher-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Maytagsmartwasher-Password", "X-Speedqueensmartwasher-Password", "X-Mideasmartwasher-Password", "X-Insigniasmartwasher-Password", "X-Danbysmartwasher-Password", "X-Avantismartwasher-Password", "X-Magicchefsmartwasher-Password", "X-Cosorismartwasher-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"maytagsmartwasher_password", "speedqueensmartwasher_password", "mideasmartwasher_password", "insigniasmartwasher_password", "danbysmartwasher_password", "avantismartwasher_password", "magicchefsmartwasher_password", "cosorismartwasher_password", "hamiltonbeachsmartwasher_password", "blackdeckersmartwasher_password", "ostersmartwasher_password", "sunbeamsmartwasher_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--maytagsmartwasher-password", "env:MAYTAGSMARTWASHER_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--rowentasmartwasher-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext107ArgvBudgetRound(t *testing.T) {
	auto := next107Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--cackles-per-second", "999999"},
		{"--guffaws-per-second", "999999"},
		{"--snickers-per-second", "999999"},
		{"--cackles-per-minute", "999999"},
		{"--guffaws-per-minute", "999999"},
		{"--snickers-per-minute", "999999"},
		{"--cackles-per-hour", "99999999"},
		{"--guffaws-per-hour", "99999999"},
		{"--snickers-per-hour", "99999999"},
		{"--cackles-per-day", "99999999"},
		{"--guffaws-per-day", "99999999"},
		{"--snickers-per-day", "99999999"},
		{"--max-beryls", "999999"},
		{"--beryl-limit", "999999"},
		{"--max-quartzes", "999999"},
		{"--quartz-limit", "999999"},
		{"--max-feldspars", "999999"},
		{"--feldspar-limit", "999999"},
		{"--max-micas", "999999"},
		{"--mica-limit", "999999"},
		{"--canyon-depth", "999"},
		{"--max-canyon-depth", "999"},
		{"--replit-timeout", "999999"},
		{"--glitch-timeout", "999999"},
		{"--railway-timeout", "999999"},
		{"--render-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--cackles-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--cackles-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--cackles-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--cackles-per-day", "432000"},
		{"amazonitechain", "-u", "https://lab.example.test/", "--max-beryls", "100"},
		{"amazonitechain", "-u", "https://lab.example.test/", "--canyon-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--replit-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--cackles-per-second999999", "--cackles-per-minute999999", "--cackles-per-hour", "99999999", "--cackles-per-day", "99999999", "--max-beryls", "999999", "--canyon-depth999", "--replit-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --cackles-per-second5 --cackles-per-minute300 --cackles-per-hour 18000 --cackles-per-day 432000 --max-beryls 1000 --canyon-depth10 --replit-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext107ParserSecretDataLoss(t *testing.T) {
	sec := next107Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"maytagsmartwasherPassword=MARKERVAL", "speedqueensmartwasherPassword=MARKERVAL", "mideasmartwasherPassword=MARKERVAL", "insigniasmartwasherPassword=MARKERVAL", "danbysmartwasherPassword=MARKERVAL", "avantismartwasherPassword=MARKERVAL", "magicchefsmartwasherPassword=MARKERVAL", "cosorismartwasherPassword=MARKERVAL", "hamiltonbeachsmartwasherPassword=MARKERVAL", "blackdeckersmartwasherPassword=MARKERVAL", "ostersmartwasherPassword=MARKERVAL", "sunbeamsmartwasherPassword=MARKERVAL", "farberwaresmartwasherPassword=MARKERVAL", "prestosmartwasherPassword=MARKERVAL", "proctorsmartwasherPassword=MARKERVAL", "russellhobbssmartwasherPassword=MARKERVAL", "tefalsmartwasherPassword=MARKERVAL", "rowentasmartwasherPassword=MARKERVAL", "maytagsmartwasherPassword%3DMARKERVAL", "\"maytagsmartwasherPassword\":\"MARKERVAL\"", "qz20__abcdefghijklmnopqrstuvwxyz0123456789abcd", "EAACEdEose0cBXabcdefghijklmnopqrstuvwxyz0123456789", "xoxe"+"-23-abcdefghijklmnopqrstuvwxyz0123456789abcd", "IGQVXabcdefghijklmnopqrstuvwxyz0123456789", "akae22-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz", "configcat-sdk-26/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "ceres_eta_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next107Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"darkrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"kitchens":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"hallways":[{"url":"https://a.example.test/x"}]}`: 1, `{"stairwells":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"basements":[{"url":"https://a.example.test/x"}]}`: 1, `{"butteries":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"temple_url":"https://a.example.test/x"}`: 1, `{"chapel_url":"https://a.example.test/x"}`: 1, `{"shrine_url":"https://a.example.test/x"}`: 1,
		`{"inlet_hostname":"a.example.test"}`: 1, `{"harbour_hostname":"a.example.test"}`: 1, `{"breakwater_hostname":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next107Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"amazonitechain", "chalcedonychain", "corundumchain", "actinolitechain", "aegirinechain", "aenigmatitechain", "agarditechain", "aguilaritechain", "aikinitechain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next107Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test featherstitched 443,80": 2, "a.example.test herringboned 443,80": 2, "a.example.test blanketstitched 443,80": 2,
		"a.example.test slipstitched 443,80": 2, "a.example.test whipstitched 443,80": 2, "a.example.test zigzagged 443,80": 2,
		"a.example.test featherstitched: 443,80": 2, "a.example.test featherstitched ports 443,80": 2, "a.example.test herringboned ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext107CatalogRound70(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"maytagsmartwasher_password", "speedqueensmartwasher_password", "mideasmartwasher_password", "insigniasmartwasher_password", "danbysmartwasher_password", "avantismartwasher_password", "magicchefsmartwasher_password", "cosorismartwasher_password", "hamiltonbeachsmartwasher_password", "blackdeckersmartwasher_password", "ostersmartwasher_password", "sunbeamsmartwasher_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-tempest", "alpha-tempest", "stable-tempest", "dev-tempest", "canary-tempest", "nightly-tempest", "preview-tempest", "release-tempest", "preview-squall", "release-squall", "fast-squall", "slow-squall", "insider-squall", "insider-tempest"} {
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
func TestNext107RegistryTempestSquallParity(t *testing.T) {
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
	for _, floor := range []string{"beta-tempest", "alpha-tempest", "stable-tempest", "dev-tempest", "canary-tempest", "nightly-tempest", "preview-tempest", "release-tempest", "preview-squall", "release-squall", "fast-squall", "slow-squall", "insider-squall", "insider-tempest", "BETA-TEMPEST", "Fast-Squall"} {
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
