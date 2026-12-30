package tools

// NEXT104 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-61 (roborocksmartvacuum/
//     ecovacssmartvacuum/irobotsmartvacuum/
//     sharkninjasmartvacuum/dreamesmartvacuum/
//     narwalsmartvacuum/eurekasmartvacuum/
//     bobsweepsmartvacuum/neatosmartvacuum/
//     mamibotsmartvacuum/proscenicsmartvacuum/
//     ilifesmartvacuum/coredysmartvacuum/
//     tesvorsmartvacuum/bagottesmartvacuum/
//     lefantsmartvacuum/kyvolsmartvacuum/
//     moosoosmartvacuum-password) + header
//     x-roborocksmartvacuum/x-ecovacssmartvacuum/
//     x-irobotsmartvacuum/x-sharkninjasmartvacuum/
//     x-dreamesmartvacuum/x-narwalsmartvacuum/
//     x-eurekasmartvacuum/x-bobsweepsmartvacuum-
//     password + URL-query/quoted-body
//     roborocksmartvacuum/ecovacssmartvacuum/
//     irobotsmartvacuum/sharkninjasmartvacuum/
//     dreamesmartvacuum/narwalsmartvacuum/
//     eurekasmartvacuum/bobsweepsmartvacuum/
//     neatosmartvacuum/mamibotsmartvacuum/
//     proscenicsmartvacuum/ilifesmartvacuum_password.
//  2. Argv budget naye unit families: shrieks/
//     wails/sobs-per-second/minute/hour/day,
//     max-peridots/peridot-limit/max-citrines/
//     citrine-limit/max-corals/coral-limit/
//     max-jaspers/jasper-limit, gulch-depth/
//     max-gulch-depth, skaffold/tilt/
//     garden/devspace-timeout, glued samet.
//  3. Parser secret round-62 camelCase
//     (roborocksmartvacuum/ecovacssmartvacuum/
//     irobotsmartvacuum/sharkninjasmartvacuum/
//     dreamesmartvacuum/narwalsmartvacuum/
//     eurekasmartvacuum/bobsweepsmartvacuum/
//     neatosmartvacuum/mamibotsmartvacuum/
//     proscenicsmartvacuum/ilifesmartvacuum/
//     coredysmartvacuum/tesvorsmartvacuum/
//     bagottesmartvacuum/lefantsmartvacuum/
//     kyvolsmartvacuum/moosoosmartvacuumPassword,
//     encoded/quoted parity) + provider qz17__,
//     EAACEdEose0cBU, xoxe-20-, IGQVU, akae19-,
//     configcat-sdk-23/, uranus_eta_ roop +
//     sculleryrooms/tackrooms/pottingrooms/dryingrooms/ironingrooms/
//     sewingrooms wrapper + abbey/priory/rectory_url
//     + cove/fjord/atoll_hostname key +
//     axinitechain/danburitechain/euclasechain/
//     hambergitechain/phenakitechain/pollucitechain/
//     rhodizitechain/sinhalitechain/tugtupitechain URL +
//     port crocheted/welted/zippered/chainstitched/
//     backstitched/crossstitched label + crocheted-colon/
//     crocheted-ports/welted-ports do-label.
//  4. Catalog round-67: source secret query key
//     roborocksmartvacuum/ecovacssmartvacuum/
//     irobotsmartvacuum/sharkninjasmartvacuum/
//     dreamesmartvacuum/narwalsmartvacuum/
//     eurekasmartvacuum/bobsweepsmartvacuum/
//     neatosmartvacuum/mamibotsmartvacuum/
//     proscenicsmartvacuum/ilifesmartvacuum_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-hailstorm + preview/release/fast/
//     slow/insider-icestorm + insider-hailstorm.
//     Ga/final/recommended float policy named baki.
//  5. Registry version_floor parity agla roop:
//     float hailstorm/icestorm roop (shared map, case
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

func TestNext104CensusSach(t *testing.T) {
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
func next104Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext104ArgvSecretRound61(t *testing.T) {
	auto := next104Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"roborocksmartvacuum-password", "ecovacssmartvacuum-password", "irobotsmartvacuum-password", "sharkninjasmartvacuum-password", "dreamesmartvacuum-password", "narwalsmartvacuum-password", "eurekasmartvacuum-password", "bobsweepsmartvacuum-password", "neatosmartvacuum-password", "mamibotsmartvacuum-password", "proscenicsmartvacuum-password", "ilifesmartvacuum-password", "coredysmartvacuum-password", "tesvorsmartvacuum-password", "bagottesmartvacuum-password", "lefantsmartvacuum-password", "kyvolsmartvacuum-password", "moosoosmartvacuum-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Roborocksmartvacuum-Password", "X-Ecovacssmartvacuum-Password", "X-Irobotsmartvacuum-Password", "X-Sharkninjasmartvacuum-Password", "X-Dreamesmartvacuum-Password", "X-Narwalsmartvacuum-Password", "X-Eurekasmartvacuum-Password", "X-Bobsweepsmartvacuum-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"roborocksmartvacuum_password", "ecovacssmartvacuum_password", "irobotsmartvacuum_password", "sharkninjasmartvacuum_password", "dreamesmartvacuum_password", "narwalsmartvacuum_password", "eurekasmartvacuum_password", "bobsweepsmartvacuum_password", "neatosmartvacuum_password", "mamibotsmartvacuum_password", "proscenicsmartvacuum_password", "ilifesmartvacuum_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--roborocksmartvacuum-password", "env:ROBOROCKSMARTVACUUM_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--moosoosmartvacuum-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext104ArgvBudgetRound(t *testing.T) {
	auto := next104Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--shrieks-per-second", "999999"},
		{"--wails-per-second", "999999"},
		{"--sobs-per-second", "999999"},
		{"--shrieks-per-minute", "999999"},
		{"--wails-per-minute", "999999"},
		{"--sobs-per-minute", "999999"},
		{"--shrieks-per-hour", "99999999"},
		{"--wails-per-hour", "99999999"},
		{"--sobs-per-hour", "99999999"},
		{"--shrieks-per-day", "99999999"},
		{"--wails-per-day", "99999999"},
		{"--sobs-per-day", "99999999"},
		{"--max-peridots", "999999"},
		{"--peridot-limit", "999999"},
		{"--max-citrines", "999999"},
		{"--citrine-limit", "999999"},
		{"--max-corals", "999999"},
		{"--coral-limit", "999999"},
		{"--max-jaspers", "999999"},
		{"--jasper-limit", "999999"},
		{"--gulch-depth", "999"},
		{"--max-gulch-depth", "999"},
		{"--skaffold-timeout", "999999"},
		{"--tilt-timeout", "999999"},
		{"--garden-timeout", "999999"},
		{"--devspace-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--shrieks-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--shrieks-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--shrieks-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--shrieks-per-day", "432000"},
		{"axinitechain", "-u", "https://lab.example.test/", "--max-peridots", "100"},
		{"axinitechain", "-u", "https://lab.example.test/", "--gulch-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--skaffold-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--shrieks-per-second999999", "--shrieks-per-minute999999", "--shrieks-per-hour", "99999999", "--shrieks-per-day", "99999999", "--max-peridots", "999999", "--gulch-depth999", "--skaffold-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --shrieks-per-second5 --shrieks-per-minute300 --shrieks-per-hour 18000 --shrieks-per-day 432000 --max-peridots 1000 --gulch-depth10 --skaffold-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext104ParserSecretDataLoss(t *testing.T) {
	sec := next104Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"roborocksmartvacuumPassword=MARKERVAL", "ecovacssmartvacuumPassword=MARKERVAL", "irobotsmartvacuumPassword=MARKERVAL", "sharkninjasmartvacuumPassword=MARKERVAL", "dreamesmartvacuumPassword=MARKERVAL", "narwalsmartvacuumPassword=MARKERVAL", "eurekasmartvacuumPassword=MARKERVAL", "bobsweepsmartvacuumPassword=MARKERVAL", "neatosmartvacuumPassword=MARKERVAL", "mamibotsmartvacuumPassword=MARKERVAL", "proscenicsmartvacuumPassword=MARKERVAL", "ilifesmartvacuumPassword=MARKERVAL", "coredysmartvacuumPassword=MARKERVAL", "tesvorsmartvacuumPassword=MARKERVAL", "bagottesmartvacuumPassword=MARKERVAL", "lefantsmartvacuumPassword=MARKERVAL", "kyvolsmartvacuumPassword=MARKERVAL", "moosoosmartvacuumPassword=MARKERVAL", "roborocksmartvacuumPassword%3DMARKERVAL", "\"roborocksmartvacuumPassword\":\"MARKERVAL\"", "qz17__abcdefghijklmnopqrstuvwxyz0123456789abcd", "EAACEdEose0cBUabcdefghijklmnopqrstuvwxyz0123456789", "xoxe"+"-20-abcdefghijklmnopqrstuvwxyz0123456789abcd", "IGQVUabcdefghijklmnopqrstuvwxyz0123456789", "akae19-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz", "configcat-sdk-23/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "uranus_eta_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next104Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"sculleryrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"tackrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"pottingrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"dryingrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"ironingrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"sewingrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"abbey_url":"https://a.example.test/x"}`: 1, `{"priory_url":"https://a.example.test/x"}`: 1, `{"rectory_url":"https://a.example.test/x"}`: 1,
		`{"cove_hostname":"a.example.test"}`: 1, `{"fjord_hostname":"a.example.test"}`: 1, `{"atoll_hostname":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next104Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"axinitechain", "danburitechain", "euclasechain", "hambergitechain", "phenakitechain", "pollucitechain", "rhodizitechain", "sinhalitechain", "tugtupitechain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next104Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test crocheted 443,80": 2, "a.example.test welted 443,80": 2, "a.example.test zippered 443,80": 2,
		"a.example.test chainstitched 443,80": 2, "a.example.test backstitched 443,80": 2, "a.example.test crossstitched 443,80": 2,
		"a.example.test crocheted: 443,80": 2, "a.example.test crocheted ports 443,80": 2, "a.example.test welted ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext104CatalogRound67(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"roborocksmartvacuum_password", "ecovacssmartvacuum_password", "irobotsmartvacuum_password", "sharkninjasmartvacuum_password", "dreamesmartvacuum_password", "narwalsmartvacuum_password", "eurekasmartvacuum_password", "bobsweepsmartvacuum_password", "neatosmartvacuum_password", "mamibotsmartvacuum_password", "proscenicsmartvacuum_password", "ilifesmartvacuum_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-hailstorm", "alpha-hailstorm", "stable-hailstorm", "dev-hailstorm", "canary-hailstorm", "nightly-hailstorm", "preview-hailstorm", "release-hailstorm", "preview-icestorm", "release-icestorm", "fast-icestorm", "slow-icestorm", "insider-icestorm", "insider-hailstorm"} {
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
func TestNext104RegistryHailstormIcestormParity(t *testing.T) {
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
	for _, floor := range []string{"beta-hailstorm", "alpha-hailstorm", "stable-hailstorm", "dev-hailstorm", "canary-hailstorm", "nightly-hailstorm", "preview-hailstorm", "release-hailstorm", "preview-icestorm", "release-icestorm", "fast-icestorm", "slow-icestorm", "insider-icestorm", "insider-hailstorm", "BETA-HAILSTORM", "Fast-Icestorm"} {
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
