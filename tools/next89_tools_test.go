package tools

// NEXT89 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-46 (visionweb/revolutionehr/
//     crystalpm/maximeyes/officemateehr/
//     eyecarepro/optosvision/topconhealth/
//     heidelbergeng/zeissvision/essilorluxottica/
//     hoyavision/nikonlenswear/shamirlens/walmanoptical/
//     abbottmedical/vspvision/marchonoptical-password)
//     + header x-visionweb/x-revolutionehr/x-crystalpm/
//     x-maximeyes/x-officemateehr/
//     x-eyecarepro/x-optosvision/x-topconhealth-
//     password + URL-query/quoted-body visionweb/
//     revolutionehr/crystalpm/maximeyes/
//     officemateehr/eyecarepro/optosvision/
//     topconhealth/heidelbergeng/zeissvision/essilorluxottica/
//     hoyavision_password.
//  2. Argv budget naye unit families: sweeps/
//     polls/rounds-per-second/minute/hour/day,
//     max-syllabi/syllabus-limit/max-textbooks/
//     textbook-limit/max-notebooks/notebook-limit/
//     max-workbooks/workbook-limit, handbook-depth/
//     max-handbook-depth, pyroscope/beyla/
//     faro/alloy-timeout, glued samet.
//  3. Parser secret round-47 camelCase (visionweb/
//     revolutionehr/crystalpm/maximeyes/
//     officemateehr/eyecarepro/optosvision/
//     topconhealth/heidelbergeng/zeissvision/essilorluxottica/
//     hoyavision/nikonlenswear/shamirlens/walmanoptical/
//     abbottmedical/vspvision/marchonopticalPassword,
//     encoded/quoted parity) + provider ls5__,
//     EAACEdEose0cBE, xoxe-5-, IGQVE, akae4-,
//     configcat-sdk-8/, mercury_beta_ roop +
//     buttresses/spandrels/entablatures/pediments/
//     architraves/friezes wrapper + gallery/atrium/
//     terrace_url + shield/beacon/
//     sentry_hostname key + kaiachain/
//     mantlechain/shapechain/zorachain/
//     opchain/arbchain/movementchain/eclipsechain/
//     goatchain URL + port obscured/concealed/
//     guarded/shielded/covered/blanketed label +
//     obscured-colon/obscured-ports/concealed-ports
//     do-label.
//  4. Catalog round-52: source secret query key
//     visionweb/revolutionehr/crystalpm/maximeyes/
//     officemateehr/eyecarepro/optosvision/
//     topconhealth/heidelbergeng/zeissvision/essilorluxottica/
//     hoyavision_password + float beta/alpha/
//     stable/dev/canary/nightly/preview/release-meteor
//     + preview/release/fast/slow/insider-nebula +
//     insider-meteor. Ga/final/recommended float
//     policy named baki.
//  5. Registry version_floor parity agla roop:
//     float meteor/nebula roop (shared map, case samet)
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

func TestNext89CensusSach(t *testing.T) {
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
func next89Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext89ArgvSecretRound46(t *testing.T) {
	auto := next89Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"visionweb-password", "revolutionehr-password", "crystalpm-password", "maximeyes-password", "officemateehr-password", "eyecarepro-password", "optosvision-password", "topconhealth-password", "heidelbergeng-password", "zeissvision-password", "essilorluxottica-password", "hoyavision-password", "nikonlenswear-password", "shamirlens-password", "walmanoptical-password", "abbottmedical-password", "vspvision-password", "marchonoptical-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Visionweb-Password", "X-Revolutionehr-Password", "X-Crystalpm-Password", "X-Maximeyes-Password", "X-Officemateehr-Password", "X-Eyecarepro-Password", "X-Optosvision-Password", "X-Topconhealth-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"visionweb_password", "revolutionehr_password", "crystalpm_password", "maximeyes_password", "officemateehr_password", "eyecarepro_password", "optosvision_password", "topconhealth_password", "heidelbergeng_password", "zeissvision_password", "essilorluxottica_password", "hoyavision_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--visionweb-password", "env:VISIONWEB_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--marchonoptical-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext89ArgvBudgetRound(t *testing.T) {
	auto := next89Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--sweeps-per-second", "999999"},
		{"--polls-per-second", "999999"},
		{"--rounds-per-second", "999999"},
		{"--sweeps-per-minute", "999999"},
		{"--polls-per-minute", "999999"},
		{"--rounds-per-minute", "999999"},
		{"--sweeps-per-hour", "99999999"},
		{"--polls-per-hour", "99999999"},
		{"--rounds-per-hour", "99999999"},
		{"--sweeps-per-day", "99999999"},
		{"--polls-per-day", "99999999"},
		{"--rounds-per-day", "99999999"},
		{"--max-syllabi", "999999"},
		{"--syllabus-limit", "999999"},
		{"--max-textbooks", "999999"},
		{"--textbook-limit", "999999"},
		{"--max-notebooks", "999999"},
		{"--notebook-limit", "999999"},
		{"--max-workbooks", "999999"},
		{"--workbook-limit", "999999"},
		{"--handbook-depth", "999"},
		{"--max-handbook-depth", "999"},
		{"--pyroscope-timeout", "999999"},
		{"--beyla-timeout", "999999"},
		{"--faro-timeout", "999999"},
		{"--alloy-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--sweeps-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--sweeps-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--sweeps-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--sweeps-per-day", "432000"},
		{"kaiachain", "-u", "https://lab.example.test/", "--max-syllabi", "100"},
		{"kaiachain", "-u", "https://lab.example.test/", "--handbook-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--pyroscope-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--sweeps-per-second999999", "--sweeps-per-minute999999", "--sweeps-per-hour", "99999999", "--sweeps-per-day", "99999999", "--max-syllabi", "999999", "--handbook-depth999", "--pyroscope-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --sweeps-per-second5 --sweeps-per-minute300 --sweeps-per-hour 18000 --sweeps-per-day 432000 --max-syllabi 1000 --handbook-depth10 --pyroscope-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext89ParserSecretDataLoss(t *testing.T) {
	sec := next89Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"visionwebPassword=MARKERVAL", "revolutionehrPassword=MARKERVAL", "crystalpmPassword=MARKERVAL", "maximeyesPassword=MARKERVAL", "officemateehrPassword=MARKERVAL", "eyecareproPassword=MARKERVAL", "optosvisionPassword=MARKERVAL", "topconhealthPassword=MARKERVAL", "heidelbergengPassword=MARKERVAL", "zeissvisionPassword=MARKERVAL", "essilorluxotticaPassword=MARKERVAL", "hoyavisionPassword=MARKERVAL", "nikonlenswearPassword=MARKERVAL", "shamirlensPassword=MARKERVAL", "walmanopticalPassword=MARKERVAL", "abbottmedicalPassword=MARKERVAL", "vspvisionPassword=MARKERVAL", "marchonopticalPassword=MARKERVAL", "visionwebPassword%3DMARKERVAL", "\"visionwebPassword\":\"MARKERVAL\"", "ls5__abcdefghijklmnopqrstuvwxyz0123456789abcd", "EAACEdEose0cBEabcdefghijklmnopqrstuvwxyz0123456789", "xoxe"+"-5-abcdefghijklmnopqrstuvwxyz0123456789abcd", "IGQVEabcdefghijklmnopqrstuvwxyz0123456789", "akae4-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz", "configcat-sdk-8/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "mercury_beta_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next89Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"buttresses":[{"url":"https://a.example.test/x"}]}`: 1, `{"spandrels":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"entablatures":[{"url":"https://a.example.test/x"}]}`: 1, `{"pediments":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"architraves":[{"url":"https://a.example.test/x"}]}`: 1, `{"friezes":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"gallery_url":"https://a.example.test/x"}`: 1, `{"atrium_url":"https://a.example.test/x"}`: 1, `{"terrace_url":"https://a.example.test/x"}`: 1,
		`{"shield_hostname":"a.example.test"}`: 1, `{"beacon_hostname":"a.example.test"}`: 1, `{"sentry_hostname":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next89Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"kaiachain", "mantlechain", "shapechain", "zorachain", "opchain", "arbchain", "movementchain", "eclipsechain", "goatchain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next89Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test obscured 443,80": 2, "a.example.test concealed 443,80": 2, "a.example.test guarded 443,80": 2,
		"a.example.test shielded 443,80": 2, "a.example.test covered 443,80": 2, "a.example.test blanketed 443,80": 2,
		"a.example.test obscured: 443,80": 2, "a.example.test obscured ports 443,80": 2, "a.example.test concealed ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext89CatalogRound52(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"visionweb_password", "revolutionehr_password", "crystalpm_password", "maximeyes_password", "officemateehr_password", "eyecarepro_password", "optosvision_password", "topconhealth_password", "heidelbergeng_password", "zeissvision_password", "essilorluxottica_password", "hoyavision_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-meteor", "alpha-meteor", "stable-meteor", "dev-meteor", "canary-meteor", "nightly-meteor", "preview-meteor", "release-meteor", "preview-nebula", "release-nebula", "fast-nebula", "slow-nebula", "insider-nebula", "insider-meteor"} {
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
func TestNext89RegistryMeteorNebulaParity(t *testing.T) {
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
	for _, floor := range []string{"beta-meteor", "alpha-meteor", "stable-meteor", "dev-meteor", "canary-meteor", "nightly-meteor", "preview-meteor", "release-meteor", "preview-nebula", "release-nebula", "fast-nebula", "slow-nebula", "insider-nebula", "insider-meteor", "BETA-METEOR", "Fast-Nebula"} {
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
