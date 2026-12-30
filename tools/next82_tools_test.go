package tools

// NEXT82 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit (kul 192 probe error line, census PASS):
//  1. Argv secret round-39 (glofox/clubready/
//     abcfitness/motionsoft/pushpress/wodify/trainheroic/
//     everfit/trainerize/myzone/gymmaster/
//     perfectgym/exerp/virtuagym/teamup/
//     arketa/classpass/fitmetrix-password)
//     + header x-glofox/x-clubready/x-abcfitness/
//     x-motionsoft/x-pushpress/x-wodify/x-trainheroic/
//     x-everfit-password + URL-query/quoted-body
//     glofox/clubready/abcfitness/motionsoft/
//     pushpress/wodify/trainheroic/everfit/
//     trainerize/myzone/gymmaster/perfectgym_password.
//  2. Argv budget naye unit families: leads/
//     orders/bookings-per-second/minute/hour/day,
//     max-videos/video-limit/max-photos/
//     photo-limit/max-songs/song-limit/
//     max-documents/document-limit, quote-depth/
//     max-quote-depth, loggly/papertrail/
//     sumologic/scalyr-timeout, glued samet.
//  3. Parser secret round-40 camelCase (glofox/
//     clubready/abcfitness/motionsoft/pushpress/
//     wodify/trainheroic/everfit/trainerize/myzone/
//     gymmaster/perfectgym/exerp/virtuagym/
//     teamup/arketa/classpass/fitmetrixPassword,
//     encoded/quoted parity) + provider amazon-Atza|, instagram-IGQVJ,
//     akamai-akab-, mercury-mercury_production_,
//     plaid-public-production-uuid,
//     configcat-sdk-1/, vault-hvr. roop + cabins/cottages/
//     villas/mansions/castles/caves wrapper +
//     gotowebinar/hangouts/skype_url + standby/shadow/
//     reserve_host key + cornchain/bobnetwork/inkchain/zircuit/
//     swellchain/etherlink/kaia/storychain/risechain URL + port
//     punched/hammered/nailed/screwed/
//     bolted/riveted label + punched-colon/
//     punched-ports/hammered-ports do-label.
//     (Provider roop sab fresh chune, probe
//     FAIL se sabit hoga.)
//  4. Catalog round-45: source secret query key
//     glofox/clubready/abcfitness/motionsoft/
//     pushpress/wodify/trainheroic/everfit/
//     trainerize/myzone/gymmaster/perfectgym_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-helper + preview/release/
//     fast/slow/insider-task + insider-helper.
//     Ga/final/recommended float policy named baki.
//  5. Registry task parity agla roop:
//     version_floor float helper/task roop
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

func TestNext82CensusSach(t *testing.T) {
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
func next82Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext82ArgvSecretRound39(t *testing.T) {
	auto := next82Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"glofox-password", "clubready-password", "abcfitness-password", "motionsoft-password", "pushpress-password", "wodify-password", "trainheroic-password", "everfit-password", "trainerize-password", "myzone-password", "gymmaster-password", "perfectgym-password", "exerp-password", "virtuagym-password", "teamup-password", "arketa-password", "classpass-password", "fitmetrix-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reetherlink", argv)
		}
	}
	for _, h := range []string{"X-Glofox-Password", "X-Clubready-Password", "X-Abcfitness-Password", "X-Motionsoft-Password", "X-Pushpress-Password", "X-Wodify-Password", "X-Trainheroic-Password", "X-Everfit-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reetherlink", argv)
		}
	}
	for _, qq := range []string{"glofox_password", "clubready_password", "abcfitness_password", "motionsoft_password", "pushpress_password", "wodify_password", "trainheroic_password", "everfit_password", "trainerize_password", "myzone_password", "gymmaster_password", "perfectgym_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reetherlink", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--glofox-password", "env:GLOFOX_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--fitmetrix-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext82ArgvBudgetRound(t *testing.T) {
	auto := next82Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--leads-per-second", "999999"}, {"--orders-per-second", "999999"}, {"--bookings-per-second", "999999"},
		{"--leads-per-minute", "999999"}, {"--orders-per-minute", "999999"}, {"--bookings-per-minute", "999999"},
		{"--leads-per-hour", "99999999"}, {"--orders-per-hour", "99999999"}, {"--bookings-per-hour", "99999999"},
		{"--leads-per-day", "99999999"}, {"--orders-per-day", "99999999"}, {"--bookings-per-day", "99999999"},
		{"--max-videos", "999999"}, {"--video-limit", "999999"}, {"--max-photos", "999999"}, {"--photo-limit", "999999"},
		{"--max-songs", "999999"}, {"--song-limit", "999999"}, {"--max-documents", "999999"}, {"--document-limit", "999999"},
		{"--quote-depth", "999"}, {"--max-quote-depth", "999"},
		{"--loggly-timeout", "999999"}, {"--papertrail-timeout", "999999"}, {"--sumologic-timeout", "999999"}, {"--scalyr-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reetherlink", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--leads-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--leads-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--leads-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--leads-per-day", "432000"},
		{"storychain", "-u", "https://lab.example.test/", "--max-videos", "100"},
		{"storychain", "-u", "https://lab.example.test/", "--quote-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--loggly-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--leads-per-second999999", "--leads-per-minute999999", "--leads-per-hour", "99999999", "--leads-per-day", "99999999", "--max-videos", "999999", "--quote-depth999", "--loggly-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --leads-per-second5 --leads-per-minute300 --leads-per-hour 18000 --leads-per-day 432000 --max-videos 1000 --quote-depth10 --loggly-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext82ParserSecretDataLoss(t *testing.T) {
	sec := next82Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"glofoxPassword=MARKERVAL", "clubreadyPassword=MARKERVAL", "abcfitnessPassword=MARKERVAL", "motionsoftPassword=MARKERVAL", "pushpressPassword=MARKERVAL", "wodifyPassword=MARKERVAL", "trainheroicPassword=MARKERVAL", "everfitPassword=MARKERVAL", "trainerizePassword=MARKERVAL", "myzonePassword=MARKERVAL", "gymmasterPassword=MARKERVAL", "perfectgymPassword=MARKERVAL", "exerpPassword=MARKERVAL", "virtuagymPassword=MARKERVAL", "teamupPassword=MARKERVAL", "arketaPassword=MARKERVAL", "classpassPassword=MARKERVAL", "fitmetrixPassword=MARKERVAL", "glofoxPassword%3DMARKERVAL", `"glofoxPassword":"MARKERVAL"`,
		"Atza|abcdefghijklmnopqrstuvwxyz0123456789ABCD",
		"IGQVJabcdefghijklmnopqrstuvwxyz0123456789", "akab-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz",
		"mercury_production_abcdefghijklmnopqrstuvwxyz0123456789", "public-production-01234567-89ab-cdef-0123-456789abcdef",
		"configcat-sdk-1/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "hvr.abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next82Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"cabins":[{"url":"https://a.example.test/x"}]}`: 1, `{"cottages":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"villas":[{"url":"https://a.example.test/x"}]}`: 1, `{"mansions":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"castles":[{"url":"https://a.example.test/x"}]}`: 1, `{"caves":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"gotowebinar_url":"https://a.example.test/x"}`: 1, `{"hangouts_url":"https://a.example.test/x"}`: 1, `{"skype_url":"https://a.example.test/x"}`: 1,
		`{"standby_host":"a.example.test"}`: 1, `{"shadow_host":"a.example.test"}`: 1, `{"reserve_host":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next82Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"cornchain", "bobnetwork", "inkchain", "zircuit", "swellchain", "etherlink", "kaia", "storychain", "risechain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next82Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test punched 443,80": 2, "a.example.test hammered 443,80": 2, "a.example.test nailed 443,80": 2,
		"a.example.test screwed 443,80": 2, "a.example.test bolted 443,80": 2, "a.example.test riveted 443,80": 2,
		"a.example.test punched: 443,80": 2, "a.example.test punched ports 443,80": 2, "a.example.test hammered ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext82CatalogRound45(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"glofox_password", "clubready_password", "abcfitness_password", "motionsoft_password", "pushpress_password", "wodify_password", "trainheroic_password", "everfit_password", "trainerize_password", "myzone_password", "gymmaster_password", "perfectgym_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-helper", "alpha-helper", "stable-helper", "dev-helper", "canary-helper", "nightly-helper", "preview-helper", "release-helper", "preview-task", "release-task", "fast-task", "slow-task", "insider-task", "insider-helper"} {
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
func TestNext82RegistryTaskParity(t *testing.T) {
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
	for _, floor := range []string{"beta-helper", "alpha-helper", "stable-helper", "dev-helper", "canary-helper", "nightly-helper", "preview-helper", "release-helper", "preview-task", "release-task", "fast-task", "slow-task", "insider-task", "insider-helper", "BETA-HELPER", "Fast-Task"} {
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
