package tools

// NEXT77 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit (kul 190 probe error line, census PASS):
//  1. Argv secret round-34 (ezyvet/avimark/
//     impromed/vetspire/covetrus/digitail/vetstoria/
//     petdesk/pawp/idexx/vetsource/
//     vetcove/whiskerdocs/shepherd/petvisor/
//     allydvm/vetsuccess/rhapsody-password)
//     + header x-ezyvet/x-avimark/x-impromed/
//     x-vetspire/x-covetrus/x-digitail/x-vetstoria/
//     x-petdesk-password + URL-query/quoted-body
//     ezyvet/avimark/impromed/vetspire/
//     covetrus/digitail/vetstoria/petdesk/
//     pawp/idexx/vetsource/vetcove_password.
//  2. Argv budget naye unit families: alerts/
//     hooks/webhooks-per-second/minute/hour/day,
//     max-pets/pet-limit/max-rooms/
//     room-limit/max-beds/bed-limit/
//     max-vehicles/vehicle-limit, nav-depth/
//     max-nav-depth, tableau/powerbi/
//     qlik/domo-timeout, glued samet.
//  3. Parser secret round-35 camelCase (ezyvet/
//     avimark/impromed/vetspire/covetrus/
//     digitail/vetstoria/petdesk/pawp/idexx/
//     vetsource/vetcove/whiskerdocs/shepherd/
//     petvisor/allydvm/vetsuccess/rhapsodyPassword,
//     encoded/quoted parity) + provider stripe-cs_live/cs_test, twilio-AC-hex32,
//     aws-AGPA/AIDA/AIPA/ANPA (airtable-pat. aur
//     twilio-SK probe me pehle se redacted the,
//     swap kiye)
//     roop + groups/squads/
//     crews/circles/clubs/societies wrapper +
//     telegram/slack/whatsapp_url + auth/login/
//     sso_host key + monad/megaeth/abstract/plume/
//     sonic/worldchain/hyperevm/katana/ink URL + port
//     charted/tabulated/listed/recorded/
//     logged/documented label + charted-colon/
//     charted-ports/tabulated-ports do-label.
//     (Provider roop sab fresh chune, probe
//     FAIL se sabit hoga.)
//  4. Catalog round-40: source secret query key
//     ezyvet/avimark/impromed/vetspire/
//     covetrus/digitail/vetstoria/petdesk/
//     pawp/idexx/vetsource/vetcove_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-driver + preview/release/
//     fast/slow/insider-firmware + insider-driver.
//     Ga/final/recommended float policy named baki.
//  5. Registry runtime parity agla roop:
//     version_floor float driver/firmware roop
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

func TestNext77CensusSach(t *testing.T) {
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
func next77Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext77ArgvSecretRound34(t *testing.T) {
	auto := next77Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"ezyvet-password", "avimark-password", "impromed-password", "vetspire-password", "covetrus-password", "digitail-password", "vetstoria-password", "petdesk-password", "pawp-password", "idexx-password", "vetsource-password", "vetcove-password", "whiskerdocs-password", "shepherd-password", "petvisor-password", "allydvm-password", "vetsuccess-password", "rhapsody-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{"X-Ezyvet-Password", "X-Avimark-Password", "X-Impromed-Password", "X-Vetspire-Password", "X-Covetrus-Password", "X-Digitail-Password", "X-Vetstoria-Password", "X-Petdesk-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, qq := range []string{"ezyvet_password", "avimark_password", "impromed_password", "vetspire_password", "covetrus_password", "digitail_password", "vetstoria_password", "petdesk_password", "pawp_password", "idexx_password", "vetsource_password", "vetcove_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want refuse", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--ezyvet-password", "env:EZYVET_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--rhapsody-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext77ArgvBudgetRound(t *testing.T) {
	auto := next77Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--alerts-per-second", "999999"}, {"--hooks-per-second", "999999"}, {"--webhooks-per-second", "999999"},
		{"--alerts-per-minute", "999999"}, {"--hooks-per-minute", "999999"}, {"--webhooks-per-minute", "999999"},
		{"--alerts-per-hour", "99999999"}, {"--hooks-per-hour", "99999999"}, {"--webhooks-per-hour", "99999999"},
		{"--alerts-per-day", "99999999"}, {"--hooks-per-day", "99999999"}, {"--webhooks-per-day", "99999999"},
		{"--max-pets", "999999"}, {"--pet-limit", "999999"}, {"--max-rooms", "999999"}, {"--room-limit", "999999"},
		{"--max-beds", "999999"}, {"--bed-limit", "999999"}, {"--max-vehicles", "999999"}, {"--vehicle-limit", "999999"},
		{"--nav-depth", "999"}, {"--max-nav-depth", "999"},
		{"--tableau-timeout", "999999"}, {"--powerbi-timeout", "999999"}, {"--qlik-timeout", "999999"}, {"--domo-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--alerts-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--alerts-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--alerts-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--alerts-per-day", "432000"},
		{"katana", "-u", "https://lab.example.test/", "--max-pets", "100"},
		{"katana", "-u", "https://lab.example.test/", "--nav-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--tableau-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--alerts-per-second999999", "--alerts-per-minute999999", "--alerts-per-hour", "99999999", "--alerts-per-day", "99999999", "--max-pets", "999999", "--nav-depth999", "--tableau-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --alerts-per-second5 --alerts-per-minute300 --alerts-per-hour 18000 --alerts-per-day 432000 --max-pets 1000 --nav-depth10 --tableau-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext77ParserSecretDataLoss(t *testing.T) {
	sec := next77Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"ezyvetPassword=MARKERVAL", "avimarkPassword=MARKERVAL", "impromedPassword=MARKERVAL", "vetspirePassword=MARKERVAL", "covetrusPassword=MARKERVAL", "digitailPassword=MARKERVAL", "vetstoriaPassword=MARKERVAL", "petdeskPassword=MARKERVAL", "pawpPassword=MARKERVAL", "idexxPassword=MARKERVAL", "vetsourcePassword=MARKERVAL", "vetcovePassword=MARKERVAL", "whiskerdocsPassword=MARKERVAL", "shepherdPassword=MARKERVAL", "petvisorPassword=MARKERVAL", "allydvmPassword=MARKERVAL", "vetsuccessPassword=MARKERVAL", "rhapsodyPassword=MARKERVAL", "ezyvetPassword%3DMARKERVAL", `"ezyvetPassword":"MARKERVAL"`,
		"cs_live_abcdefghijklmnopqrstuvwxyz0123456789",
		"cs_test_abcdefghijklmnopqrstuvwxyz0123456789", "ANPA0123456789ABCDEF",
		"AC01"+"23456789abcdef0123456789abcdef", "AGPA0123456789ABCDEF",
		"AIDA0123456789ABCDEF", "AIPA0123456789ABCDEF"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next77Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"groups":[{"url":"https://a.example.test/x"}]}`: 1, `{"squads":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"crews":[{"url":"https://a.example.test/x"}]}`: 1, `{"circles":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"clubs":[{"url":"https://a.example.test/x"}]}`: 1, `{"societies":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"telegram_url":"https://a.example.test/x"}`: 1, `{"slack_url":"https://a.example.test/x"}`: 1, `{"whatsapp_url":"https://a.example.test/x"}`: 1,
		`{"auth_host":"a.example.test"}`: 1, `{"login_host":"a.example.test"}`: 1, `{"sso_host":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next77Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"monad", "megaeth", "abstract", "plume", "sonic", "worldchain", "hyperevm", "katana", "ink", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next77Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test charted 443,80": 2, "a.example.test tabulated 443,80": 2, "a.example.test listed 443,80": 2,
		"a.example.test recorded 443,80": 2, "a.example.test logged 443,80": 2, "a.example.test documented 443,80": 2,
		"a.example.test charted: 443,80": 2, "a.example.test charted ports 443,80": 2, "a.example.test tabulated ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext77CatalogRound40(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"ezyvet_password", "avimark_password", "impromed_password", "vetspire_password", "covetrus_password", "digitail_password", "vetstoria_password", "petdesk_password", "pawp_password", "idexx_password", "vetsource_password", "vetcove_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-driver", "alpha-driver", "stable-driver", "dev-driver", "canary-driver", "nightly-driver", "preview-driver", "release-driver", "preview-firmware", "release-firmware", "fast-firmware", "slow-firmware", "insider-firmware", "insider-driver"} {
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
func TestNext77RegistryRuntimeParity(t *testing.T) {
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
	for _, floor := range []string{"beta-driver", "alpha-driver", "stable-driver", "dev-driver", "canary-driver", "nightly-driver", "preview-driver", "release-driver", "preview-firmware", "release-firmware", "fast-firmware", "slow-firmware", "insider-firmware", "insider-driver", "BETA-MODULE", "Fast-Firmware"} {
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
