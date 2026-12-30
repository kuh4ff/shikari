package tools

// NEXT83 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit (kul 192 probe error line, census PASS):
//  1. Argv secret round-40 (mews/cloudbeds/
//     siteminder/roommaster/hotelogix/axisrooms/staah/
//     littlehotelier/guestline/rmscloud/newbook/
//     rezlynx/clockpms/protel/apaleo/
//     guesty/hostaway/lodgify-password)
//     + header x-mews/x-cloudbeds/x-siteminder/
//     x-roommaster/x-hotelogix/x-axisrooms/x-staah/
//     x-littlehotelier-password + URL-query/quoted-body
//     mews/cloudbeds/siteminder/roommaster/
//     hotelogix/axisrooms/staah/littlehotelier/
//     guestline/rmscloud/newbook/rezlynx_password.
//  2. Argv budget naye unit families: trials/
//     signups/installs-per-second/minute/hour/day,
//     max-tracks/track-limit/max-courses/
//     course-limit/max-lessons/lesson-limit/
//     max-modules/module-limit, outline-depth/
//     max-outline-depth, instana/coralogix/
//     sematext/atatus-timeout, glued samet.
//  3. Parser secret round-41 camelCase (mews/
//     cloudbeds/siteminder/roommaster/hotelogix/
//     axisrooms/staah/littlehotelier/guestline/rmscloud/
//     newbook/rezlynx/clockpms/protel/
//     apaleo/guesty/hostaway/lodgifyPassword,
//     encoded/quoted parity) + provider woocommerce-ck_live_, doppler-dp.o.,
//     instagram-IGQWR, akamai-akaa-,
//     mercury-mercury_sandbox_,
//     configcat-sdk-2/, azure-SharedAccessSignature roop + barns/sheds/
//     garages/workshops/studios/lofts wrapper +
//     starleaf/pexip/eyeson_url + downstream/tertiary/
//     spare_host key + plumechain/sonicchain/morphchain/taikochain/
//     nearprotocol/suichain/tonchain/tronchain/cosmoschain URL + port
//     latched/hinged/propped/tethered/
//     buckled/chained label + latched-colon/
//     latched-ports/hinged-ports do-label.
//     (Provider roop sab fresh chune, probe
//     FAIL se sabit hoga.)
//  4. Catalog round-46: source secret query key
//     mews/cloudbeds/siteminder/roommaster/
//     hotelogix/axisrooms/staah/littlehotelier/
//     guestline/rmscloud/newbook/rezlynx_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-sidecar + preview/release/
//     fast/slow/insider-gateway + insider-sidecar.
//     Ga/final/recommended float policy named baki.
//  5. Registry gateway parity agla roop:
//     version_floor float sidecar/gateway roop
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

func TestNext83CensusSach(t *testing.T) {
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
func next83Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext83ArgvSecretRound40(t *testing.T) {
	auto := next83Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"mews-password", "cloudbeds-password", "siteminder-password", "roommaster-password", "hotelogix-password", "axisrooms-password", "staah-password", "littlehotelier-password", "guestline-password", "rmscloud-password", "newbook-password", "rezlynx-password", "clockpms-password", "protel-password", "apaleo-password", "guesty-password", "hostaway-password", "lodgify-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Mews-Password", "X-Cloudbeds-Password", "X-Siteminder-Password", "X-Roommaster-Password", "X-Hotelogix-Password", "X-Axisrooms-Password", "X-Staah-Password", "X-Littlehotelier-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"mews_password", "cloudbeds_password", "siteminder_password", "roommaster_password", "hotelogix_password", "axisrooms_password", "staah_password", "littlehotelier_password", "guestline_password", "rmscloud_password", "newbook_password", "rezlynx_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--mews-password", "env:MEWS_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--lodgify-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext83ArgvBudgetRound(t *testing.T) {
	auto := next83Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--trials-per-second", "999999"}, {"--signups-per-second", "999999"}, {"--installs-per-second", "999999"},
		{"--trials-per-minute", "999999"}, {"--signups-per-minute", "999999"}, {"--installs-per-minute", "999999"},
		{"--trials-per-hour", "99999999"}, {"--signups-per-hour", "99999999"}, {"--installs-per-hour", "99999999"},
		{"--trials-per-day", "99999999"}, {"--signups-per-day", "99999999"}, {"--installs-per-day", "99999999"},
		{"--max-tracks", "999999"}, {"--track-limit", "999999"}, {"--max-courses", "999999"}, {"--course-limit", "999999"},
		{"--max-lessons", "999999"}, {"--lesson-limit", "999999"}, {"--max-modules", "999999"}, {"--module-limit", "999999"},
		{"--outline-depth", "999"}, {"--max-outline-depth", "999"},
		{"--instana-timeout", "999999"}, {"--coralogix-timeout", "999999"}, {"--sematext-timeout", "999999"}, {"--atatus-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--trials-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--trials-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--trials-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--trials-per-day", "432000"},
		{"tronchain", "-u", "https://lab.example.test/", "--max-tracks", "100"},
		{"tronchain", "-u", "https://lab.example.test/", "--outline-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--instana-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--trials-per-second999999", "--trials-per-minute999999", "--trials-per-hour", "99999999", "--trials-per-day", "99999999", "--max-tracks", "999999", "--outline-depth999", "--instana-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --trials-per-second5 --trials-per-minute300 --trials-per-hour 18000 --trials-per-day 432000 --max-tracks 1000 --outline-depth10 --instana-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext83ParserSecretDataLoss(t *testing.T) {
	sec := next83Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"mewsPassword=MARKERVAL", "cloudbedsPassword=MARKERVAL", "siteminderPassword=MARKERVAL", "roommasterPassword=MARKERVAL", "hotelogixPassword=MARKERVAL", "axisroomsPassword=MARKERVAL", "staahPassword=MARKERVAL", "littlehotelierPassword=MARKERVAL", "guestlinePassword=MARKERVAL", "rmscloudPassword=MARKERVAL", "newbookPassword=MARKERVAL", "rezlynxPassword=MARKERVAL", "clockpmsPassword=MARKERVAL", "protelPassword=MARKERVAL", "apaleoPassword=MARKERVAL", "guestyPassword=MARKERVAL", "hostawayPassword=MARKERVAL", "lodgifyPassword=MARKERVAL", "mewsPassword%3DMARKERVAL", `"mewsPassword":"MARKERVAL"`,
		"ck_live_abcdefghijklmnopqrstuvwxyz0123456789abcd",
		"dp.o.abcdefghijklmnopqrstuvwxyz0123456789", "IGQWRabcdefghijklmnopqrstuvwxyz0123456789",
		"akaa-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz", "mercury_sandbox_abcdefghijklmnopqrstuvwxyz0123456789",
		"configcat-sdk-2/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "SharedAccessSignature=sr=https%3A%2F%2Fexample.servicebus.windows.net%2F&sig=abcdefghijklmnopqrstuvwxyz0123456789abcd%3D&se=1234567890&skn=RootManageSharedAccessKey"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next83Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"barns":[{"url":"https://a.example.test/x"}]}`: 1, `{"sheds":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"garages":[{"url":"https://a.example.test/x"}]}`: 1, `{"workshops":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"studios":[{"url":"https://a.example.test/x"}]}`: 1, `{"lofts":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"starleaf_url":"https://a.example.test/x"}`: 1, `{"pexip_url":"https://a.example.test/x"}`: 1, `{"eyeson_url":"https://a.example.test/x"}`: 1,
		`{"downstream_host":"a.example.test"}`: 1, `{"tertiary_host":"a.example.test"}`: 1, `{"spare_host":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next83Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"plumechain", "sonicchain", "morphchain", "taikochain", "nearprotocol", "suichain", "tonchain", "tronchain", "cosmoschain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next83Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test latched 443,80": 2, "a.example.test hinged 443,80": 2, "a.example.test propped 443,80": 2,
		"a.example.test tethered 443,80": 2, "a.example.test buckled 443,80": 2, "a.example.test chained 443,80": 2,
		"a.example.test latched: 443,80": 2, "a.example.test latched ports 443,80": 2, "a.example.test hinged ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext83CatalogRound46(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"mews_password", "cloudbeds_password", "siteminder_password", "roommaster_password", "hotelogix_password", "axisrooms_password", "staah_password", "littlehotelier_password", "guestline_password", "rmscloud_password", "newbook_password", "rezlynx_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-sidecar", "alpha-sidecar", "stable-sidecar", "dev-sidecar", "canary-sidecar", "nightly-sidecar", "preview-sidecar", "release-sidecar", "preview-gateway", "release-gateway", "fast-gateway", "slow-gateway", "insider-gateway", "insider-sidecar"} {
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
func TestNext83RegistryGatewayParity(t *testing.T) {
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
	for _, floor := range []string{"beta-sidecar", "alpha-sidecar", "stable-sidecar", "dev-sidecar", "canary-sidecar", "nightly-sidecar", "preview-sidecar", "release-sidecar", "preview-gateway", "release-gateway", "fast-gateway", "slow-gateway", "insider-gateway", "insider-sidecar", "BETA-SIDECAR", "Fast-Gateway"} {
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
