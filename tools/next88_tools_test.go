package tools

// NEXT88 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-45 (dentrixascend/curvehero/
//     denticon/dolphinimaging/topsortho/
//     cloud9ortho/orthotrac/sesamedental/
//     carestreamdental/henryscheindental/pattersondental/
//     bencodental/darbydental/frontierdental/net32dental/
//     orthobanc/orthomoney/orthoselect-password)
//     + header x-dentrixascend/x-curvehero/x-denticon/
//     x-dolphinimaging/x-topsortho/
//     x-cloud9ortho/x-orthotrac/x-sesamedental-
//     password + URL-query/quoted-body dentrixascend/
//     curvehero/denticon/dolphinimaging/
//     topsortho/cloud9ortho/orthotrac/
//     sesamedental/carestreamdental/henryscheindental/pattersondental/
//     bencodental_password.
//  2. Argv budget naye unit families: checkpoints/
//     heartbeats/crawls-per-second/minute/hour/day,
//     max-timetables/timetable-limit/max-rosters/
//     roster-limit/max-attendances/attendance-limit/
//     max-enrollments/enrollment-limit, timetable-depth/
//     max-timetable-depth, tempo/loki/
//     mimir/cortex-timeout, glued samet.
//  3. Parser secret round-46 camelCase (dentrixascend/
//     curvehero/denticon/dolphinimaging/
//     topsortho/cloud9ortho/orthotrac/
//     sesamedental/carestreamdental/henryscheindental/pattersondental/
//     bencodental/darbydental/frontierdental/net32dental/
//     orthobanc/orthomoney/orthoselectPassword,
//     encoded/quoted parity) + provider ls4__,
//     EAACEdEose0cBD, xoxe-4-, IGQVD, akae3-,
//     configcat-sdk-7/, mercury_dev_ roop +
//     colonnades/porticoes/arcades/cloisters/
//     ambulatories/triforiums wrapper + booth/kiosk/
//     lobby_url + edge/cache/
//     relay_hostname key + minachain/
//     celestiachain/eigenchain/babylonchain/
//     monadchain/megachain/abstractchain/fuelchain/
//     scrollchain URL + port screened/cloaked/
//     shrouded/hooded/muffled/swathed label +
//     screened-colon/screened-ports/cloaked-ports
//     do-label.
//  4. Catalog round-51: source secret query key
//     dentrixascend/curvehero/denticon/dolphinimaging/
//     topsortho/cloud9ortho/orthotrac/
//     sesamedental/carestreamdental/henryscheindental/pattersondental/
//     bencodental_password + float beta/alpha/
//     stable/dev/canary/nightly/preview/release-comet
//     + preview/release/fast/slow/insider-asteroid +
//     insider-comet. Ga/final/recommended float
//     policy named baki.
//  5. Registry version_floor parity agla roop:
//     float comet/asteroid roop (shared map, case samet)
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

func TestNext88CensusSach(t *testing.T) {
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
func next88Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext88ArgvSecretRound45(t *testing.T) {
	auto := next88Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"dentrixascend-password", "curvehero-password", "denticon-password", "dolphinimaging-password", "topsortho-password", "cloud9ortho-password", "orthotrac-password", "sesamedental-password", "carestreamdental-password", "henryscheindental-password", "pattersondental-password", "bencodental-password", "darbydental-password", "frontierdental-password", "net32dental-password", "orthobanc-password", "orthomoney-password", "orthoselect-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Dentrixascend-Password", "X-Curvehero-Password", "X-Denticon-Password", "X-Dolphinimaging-Password", "X-Topsortho-Password", "X-Cloud9ortho-Password", "X-Orthotrac-Password", "X-Sesamedental-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"dentrixascend_password", "curvehero_password", "denticon_password", "dolphinimaging_password", "topsortho_password", "cloud9ortho_password", "orthotrac_password", "sesamedental_password", "carestreamdental_password", "henryscheindental_password", "pattersondental_password", "bencodental_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--dentrixascend-password", "env:DENTRIXASCEND_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--orthoselect-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext88ArgvBudgetRound(t *testing.T) {
	auto := next88Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--checkpoints-per-second", "999999"},
		{"--heartbeats-per-second", "999999"},
		{"--crawls-per-second", "999999"},
		{"--checkpoints-per-minute", "999999"},
		{"--heartbeats-per-minute", "999999"},
		{"--crawls-per-minute", "999999"},
		{"--checkpoints-per-hour", "99999999"},
		{"--heartbeats-per-hour", "99999999"},
		{"--crawls-per-hour", "99999999"},
		{"--checkpoints-per-day", "99999999"},
		{"--heartbeats-per-day", "99999999"},
		{"--crawls-per-day", "99999999"},
		{"--max-timetables", "999999"},
		{"--timetable-limit", "999999"},
		{"--max-rosters", "999999"},
		{"--roster-limit", "999999"},
		{"--max-attendances", "999999"},
		{"--attendance-limit", "999999"},
		{"--max-enrollments", "999999"},
		{"--enrollment-limit", "999999"},
		{"--timetable-depth", "999"},
		{"--max-timetable-depth", "999"},
		{"--tempo-timeout", "999999"},
		{"--loki-timeout", "999999"},
		{"--mimir-timeout", "999999"},
		{"--cortex-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--checkpoints-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--checkpoints-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--checkpoints-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--checkpoints-per-day", "432000"},
		{"minachain", "-u", "https://lab.example.test/", "--max-timetables", "100"},
		{"minachain", "-u", "https://lab.example.test/", "--timetable-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--tempo-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--checkpoints-per-second999999", "--checkpoints-per-minute999999", "--checkpoints-per-hour", "99999999", "--checkpoints-per-day", "99999999", "--max-timetables", "999999", "--timetable-depth999", "--tempo-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --checkpoints-per-second5 --checkpoints-per-minute300 --checkpoints-per-hour 18000 --checkpoints-per-day 432000 --max-timetables 1000 --timetable-depth10 --tempo-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext88ParserSecretDataLoss(t *testing.T) {
	sec := next88Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"dentrixascendPassword=MARKERVAL", "curveheroPassword=MARKERVAL", "denticonPassword=MARKERVAL", "dolphinimagingPassword=MARKERVAL", "topsorthoPassword=MARKERVAL", "cloud9orthoPassword=MARKERVAL", "orthotracPassword=MARKERVAL", "sesamedentalPassword=MARKERVAL", "carestreamdentalPassword=MARKERVAL", "henryscheindentalPassword=MARKERVAL", "pattersondentalPassword=MARKERVAL", "bencodentalPassword=MARKERVAL", "darbydentalPassword=MARKERVAL", "frontierdentalPassword=MARKERVAL", "net32dentalPassword=MARKERVAL", "orthobancPassword=MARKERVAL", "orthomoneyPassword=MARKERVAL", "orthoselectPassword=MARKERVAL", "dentrixascendPassword%3DMARKERVAL", "\"dentrixascendPassword\":\"MARKERVAL\"", "ls4__abcdefghijklmnopqrstuvwxyz0123456789abcd", "EAACEdEose0cBDabcdefghijklmnopqrstuvwxyz0123456789", "xoxe"+"-4-abcdefghijklmnopqrstuvwxyz0123456789abcd", "IGQVDabcdefghijklmnopqrstuvwxyz0123456789", "akae3-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz", "configcat-sdk-7/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "mercury_dev_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next88Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"colonnades":[{"url":"https://a.example.test/x"}]}`: 1, `{"porticoes":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"arcades":[{"url":"https://a.example.test/x"}]}`: 1, `{"cloisters":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"ambulatories":[{"url":"https://a.example.test/x"}]}`: 1, `{"triforiums":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"booth_url":"https://a.example.test/x"}`: 1, `{"kiosk_url":"https://a.example.test/x"}`: 1, `{"lobby_url":"https://a.example.test/x"}`: 1,
		`{"edge_hostname":"a.example.test"}`: 1, `{"cache_hostname":"a.example.test"}`: 1, `{"relay_hostname":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next88Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"minachain", "celestiachain", "eigenchain", "babylonchain", "monadchain", "megachain", "abstractchain", "fuelchain", "scrollchain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next88Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test screened 443,80": 2, "a.example.test cloaked 443,80": 2, "a.example.test shrouded 443,80": 2,
		"a.example.test hooded 443,80": 2, "a.example.test muffled 443,80": 2, "a.example.test swathed 443,80": 2,
		"a.example.test screened: 443,80": 2, "a.example.test screened ports 443,80": 2, "a.example.test cloaked ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext88CatalogRound51(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"dentrixascend_password", "curvehero_password", "denticon_password", "dolphinimaging_password", "topsortho_password", "cloud9ortho_password", "orthotrac_password", "sesamedental_password", "carestreamdental_password", "henryscheindental_password", "pattersondental_password", "bencodental_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-comet", "alpha-comet", "stable-comet", "dev-comet", "canary-comet", "nightly-comet", "preview-comet", "release-comet", "preview-asteroid", "release-asteroid", "fast-asteroid", "slow-asteroid", "insider-asteroid", "insider-comet"} {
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
func TestNext88RegistryCometAsteroidParity(t *testing.T) {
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
	for _, floor := range []string{"beta-comet", "alpha-comet", "stable-comet", "dev-comet", "canary-comet", "nightly-comet", "preview-comet", "release-comet", "preview-asteroid", "release-asteroid", "fast-asteroid", "slow-asteroid", "insider-asteroid", "insider-comet", "BETA-COMET", "Fast-Asteroid"} {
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
