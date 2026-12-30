package tools

// NEXT86 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-43 (tukios/funeralone/
//     passare/frontrunnerpro/halcyonmortuary/
//     srscomputing/mortware/funeraltech/
//     osirissoftware/plotbox/everplans/
//     lanternfarewell/sitelink/storlogix/storedge/
//     unitrac/quikstor/storable-password)
//     + header x-tukios/x-funeralone/x-passare/
//     x-frontrunnerpro/x-halcyonmortuary/
//     x-srscomputing/x-mortware/x-funeraltech-
//     password + URL-query/quoted-body tukios/
//     funeralone/passare/frontrunnerpro/
//     halcyonmortuary/srscomputing/mortware/
//     funeraltech/osirissoftware/plotbox/everplans/
//     lanternfarewell_password.
//  2. Argv budget naye unit families: migrations/
//     snapshots/restores-per-second/minute/hour/day,
//     max-lectures/lecture-limit/max-assignments/
//     assignment-limit/max-seminars/seminar-limit/
//     max-workshops/workshop-limit, syllabus-depth/
//     max-syllabus-depth, elasticapm/prometheus/
//     jaeger/zipkin-timeout, glued samet.
//  3. Parser secret round-44 camelCase (tukios/
//     funeralone/passare/frontrunnerpro/
//     halcyonmortuary/srscomputing/mortware/
//     funeraltech/osirissoftware/plotbox/everplans/
//     lanternfarewell/sitelink/storlogix/storedge/
//     unitrac/quikstor/storablePassword,
//     encoded/quoted parity) + provider ls2__,
//     EAACEdEose0cBB, xoxe-2-, IGQVB, akae-,
//     configcat-sdk-5/, mercury_prod_ roop +
//     solariums/conservatories/orangeries/atriums/
//     courtyards/loggias wrapper + room/session/
//     broadcast_url + origin/upstream/
//     backend_hostname key + bitcoinchain/
//     litecoinchain/dogecoinchain/ripplechain/
//     kaspachain/tronichain/tonichain/xrplchain/
//     bnbchain URL + port secured/attached/
//     knotted/taped/stitched/sewn label +
//     secured-colon/secured-ports/attached-ports
//     do-label.
//  4. Catalog round-49: source secret query key
//     tukios/funeralone/passare/frontrunnerpro/
//     halcyonmortuary/srscomputing/mortware/
//     funeraltech/osirissoftware/plotbox/everplans/
//     lanternfarewell_password + float beta/alpha/
//     stable/dev/canary/nightly/preview/release-loop
//     + preview/release/fast/slow/insider-arc +
//     insider-loop. Ga/final/recommended float
//     policy named baki.
//  5. Registry version_floor parity agla roop:
//     float loop/arc roop (shared map, case samet)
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

func TestNext86CensusSach(t *testing.T) {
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
func next86Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext86ArgvSecretRound43(t *testing.T) {
	auto := next86Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"tukios-password", "funeralone-password", "passare-password", "frontrunnerpro-password", "halcyonmortuary-password", "srscomputing-password", "mortware-password", "funeraltech-password", "osirissoftware-password", "plotbox-password", "everplans-password", "lanternfarewell-password", "sitelink-password", "storlogix-password", "storedge-password", "unitrac-password", "quikstor-password", "storable-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Tukios-Password", "X-Funeralone-Password", "X-Passare-Password", "X-Frontrunnerpro-Password", "X-Halcyonmortuary-Password", "X-Srscomputing-Password", "X-Mortware-Password", "X-Funeraltech-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"tukios_password", "funeralone_password", "passare_password", "frontrunnerpro_password", "halcyonmortuary_password", "srscomputing_password", "mortware_password", "funeraltech_password", "osirissoftware_password", "plotbox_password", "everplans_password", "lanternfarewell_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--tukios-password", "env:TUKIOS_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--storable-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext86ArgvBudgetRound(t *testing.T) {
	auto := next86Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--migrations-per-second", "999999"},
		{"--snapshots-per-second", "999999"},
		{"--restores-per-second", "999999"},
		{"--migrations-per-minute", "999999"},
		{"--snapshots-per-minute", "999999"},
		{"--restores-per-minute", "999999"},
		{"--migrations-per-hour", "99999999"},
		{"--snapshots-per-hour", "99999999"},
		{"--restores-per-hour", "99999999"},
		{"--migrations-per-day", "99999999"},
		{"--snapshots-per-day", "99999999"},
		{"--restores-per-day", "99999999"},
		{"--max-lectures", "999999"},
		{"--lecture-limit", "999999"},
		{"--max-assignments", "999999"},
		{"--assignment-limit", "999999"},
		{"--max-seminars", "999999"},
		{"--seminar-limit", "999999"},
		{"--max-workshops", "999999"},
		{"--workshop-limit", "999999"},
		{"--syllabus-depth", "999"},
		{"--max-syllabus-depth", "999"},
		{"--elasticapm-timeout", "999999"},
		{"--prometheus-timeout", "999999"},
		{"--jaeger-timeout", "999999"},
		{"--zipkin-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--migrations-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--migrations-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--migrations-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--migrations-per-day", "432000"},
		{"bitcoinchain", "-u", "https://lab.example.test/", "--max-lectures", "100"},
		{"bitcoinchain", "-u", "https://lab.example.test/", "--syllabus-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--elasticapm-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--migrations-per-second999999", "--migrations-per-minute999999", "--migrations-per-hour", "99999999", "--migrations-per-day", "99999999", "--max-lectures", "999999", "--syllabus-depth999", "--elasticapm-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --migrations-per-second5 --migrations-per-minute300 --migrations-per-hour 18000 --migrations-per-day 432000 --max-lectures 1000 --syllabus-depth10 --elasticapm-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext86ParserSecretDataLoss(t *testing.T) {
	sec := next86Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"tukiosPassword=MARKERVAL", "funeralonePassword=MARKERVAL", "passarePassword=MARKERVAL", "frontrunnerproPassword=MARKERVAL", "halcyonmortuaryPassword=MARKERVAL", "srscomputingPassword=MARKERVAL", "mortwarePassword=MARKERVAL", "funeraltechPassword=MARKERVAL", "osirissoftwarePassword=MARKERVAL", "plotboxPassword=MARKERVAL", "everplansPassword=MARKERVAL", "lanternfarewellPassword=MARKERVAL", "sitelinkPassword=MARKERVAL", "storlogixPassword=MARKERVAL", "storedgePassword=MARKERVAL", "unitracPassword=MARKERVAL", "quikstorPassword=MARKERVAL", "storablePassword=MARKERVAL", "tukiosPassword%3DMARKERVAL", "\"tukiosPassword\":\"MARKERVAL\"", "ls2__abcdefghijklmnopqrstuvwxyz0123456789abcd", "EAACEdEose0cBBabcdefghijklmnopqrstuvwxyz0123456789", "xoxe"+"-2-abcdefghijklmnopqrstuvwxyz0123456789abcd", "IGQVBabcdefghijklmnopqrstuvwxyz0123456789", "akae-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz", "configcat-sdk-5/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "mercury_prod_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next86Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"solariums":[{"url":"https://a.example.test/x"}]}`: 1, `{"conservatories":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"orangeries":[{"url":"https://a.example.test/x"}]}`: 1, `{"atriums":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"courtyards":[{"url":"https://a.example.test/x"}]}`: 1, `{"loggias":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"room_url":"https://a.example.test/x"}`: 1, `{"session_url":"https://a.example.test/x"}`: 1, `{"broadcast_url":"https://a.example.test/x"}`: 1,
		`{"origin_hostname":"a.example.test"}`: 1, `{"upstream_hostname":"a.example.test"}`: 1, `{"backend_hostname":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next86Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"bitcoinchain", "litecoinchain", "dogecoinchain", "ripplechain", "kaspachain", "tronichain", "tonichain", "xrplchain", "bnbchain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next86Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test secured 443,80": 2, "a.example.test attached 443,80": 2, "a.example.test knotted 443,80": 2,
		"a.example.test taped 443,80": 2, "a.example.test stitched 443,80": 2, "a.example.test sewn 443,80": 2,
		"a.example.test secured: 443,80": 2, "a.example.test secured ports 443,80": 2, "a.example.test attached ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext86CatalogRound49(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"tukios_password", "funeralone_password", "passare_password", "frontrunnerpro_password", "halcyonmortuary_password", "srscomputing_password", "mortware_password", "funeraltech_password", "osirissoftware_password", "plotbox_password", "everplans_password", "lanternfarewell_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-loop", "alpha-loop", "stable-loop", "dev-loop", "canary-loop", "nightly-loop", "preview-loop", "release-loop", "preview-arc", "release-arc", "fast-arc", "slow-arc", "insider-arc", "insider-loop"} {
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
func TestNext86RegistryLoopArcParity(t *testing.T) {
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
	for _, floor := range []string{"beta-loop", "alpha-loop", "stable-loop", "dev-loop", "canary-loop", "nightly-loop", "preview-loop", "release-loop", "preview-arc", "release-arc", "fast-arc", "slow-arc", "insider-arc", "insider-loop", "BETA-LOOP", "Fast-Arc"} {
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
