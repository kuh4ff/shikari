package tools

// NEXT81 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit (kul 192 probe error line, census PASS):
//  1. Argv secret round-38 (lawpay/gravitylegal/
//     docketwise/casepeer/cloudlex/smartadvocate/tabs3/
//     pclaw/abacuslaw/amicusattorney/fastcase/
//     bloomberglaw/vlex/docketalarm/trellis/
//     clearbrief/juris/prolaw-password)
//     + header x-lawpay/x-gravitylegal/x-docketwise/
//     x-casepeer/x-cloudlex/x-smartadvocate/x-tabs3/
//     x-pclaw-password + URL-query/quoted-body
//     lawpay/gravitylegal/docketwise/casepeer/
//     cloudlex/smartadvocate/tabs3/pclaw/
//     abacuslaw/amicusattorney/fastcase/bloomberglaw_password.
//  2. Argv budget naye unit families: visits/
//     clicks/impressions-per-second/minute/hour/day,
//     max-repos/repo-limit/max-folders/
//     folder-limit/max-albums/album-limit/
//     max-playlists/playlist-limit, follow-depth/
//     max-follow-depth, newrelic/rollbar/
//     bugsnag/airbrake-timeout, glued samet.
//  3. Parser secret round-39 camelCase (lawpay/
//     gravitylegal/docketwise/casepeer/cloudlex/
//     smartadvocate/tabs3/pclaw/abacuslaw/amicusattorney/
//     fastcase/bloomberglaw/vlex/docketalarm/
//     trellis/clearbrief/juris/prolawPassword,
//     encoded/quoted parity) + provider launchdarkly-mob-/api-uuid,
//     discord-mfa., amazon-amzn1.ask.account.,
//     neon-npg_, xata-xau_, supabase-sb_publishable_ roop + nests/dens/
//     burrows/warrens/lairs/bundles wrapper +
//     ringcentral/dialpad/aircall_url + vault/bastion/
//     jump_host key + linea/canto/flare/songbird/
//     aurora/fuse/sui/kaspa/kujira URL + port
//     tagged/scrawled/chalked/engraved/
//     embossed/branded label + tagged-colon/
//     tagged-ports/scrawled-ports do-label.
//     (Provider roop sab fresh chune, probe
//     FAIL se sabit hoga.)
//  4. Catalog round-44: source secret query key
//     lawpay/gravitylegal/docketwise/casepeer/
//     cloudlex/smartadvocate/tabs3/pclaw/
//     abacuslaw/amicusattorney/fastcase/bloomberglaw_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-runner + preview/release/
//     fast/slow/insider-client + insider-runner.
//     Ga/final/recommended float policy named baki.
//  5. Registry client parity agla roop:
//     version_floor float runner/client roop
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

func TestNext81CensusSach(t *testing.T) {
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
func next81Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext81ArgvSecretRound38(t *testing.T) {
	auto := next81Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"lawpay-password", "gravitylegal-password", "docketwise-password", "casepeer-password", "cloudlex-password", "smartadvocate-password", "tabs3-password", "pclaw-password", "abacuslaw-password", "amicusattorney-password", "fastcase-password", "bloomberglaw-password", "vlex-password", "docketalarm-password", "trellis-password", "clearbrief-password", "juris-password", "prolaw-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{"X-Lawpay-Password", "X-Gravitylegal-Password", "X-Docketwise-Password", "X-Casepeer-Password", "X-Cloudlex-Password", "X-Smartadvocate-Password", "X-Tabs3-Password", "X-Pclaw-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, qq := range []string{"lawpay_password", "gravitylegal_password", "docketwise_password", "casepeer_password", "cloudlex_password", "smartadvocate_password", "tabs3_password", "pclaw_password", "abacuslaw_password", "amicusattorney_password", "fastcase_password", "bloomberglaw_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want refuse", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--lawpay-password", "env:LAWPAY_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--prolaw-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext81ArgvBudgetRound(t *testing.T) {
	auto := next81Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--visits-per-second", "999999"}, {"--clicks-per-second", "999999"}, {"--impressions-per-second", "999999"},
		{"--visits-per-minute", "999999"}, {"--clicks-per-minute", "999999"}, {"--impressions-per-minute", "999999"},
		{"--visits-per-hour", "99999999"}, {"--clicks-per-hour", "99999999"}, {"--impressions-per-hour", "99999999"},
		{"--visits-per-day", "99999999"}, {"--clicks-per-day", "99999999"}, {"--impressions-per-day", "99999999"},
		{"--max-repos", "999999"}, {"--repo-limit", "999999"}, {"--max-folders", "999999"}, {"--folder-limit", "999999"},
		{"--max-albums", "999999"}, {"--album-limit", "999999"}, {"--max-playlists", "999999"}, {"--playlist-limit", "999999"},
		{"--follow-depth", "999"}, {"--max-follow-depth", "999"},
		{"--newrelic-timeout", "999999"}, {"--rollbar-timeout", "999999"}, {"--bugsnag-timeout", "999999"}, {"--airbrake-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--visits-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--visits-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--visits-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--visits-per-day", "432000"},
		{"kaspa", "-u", "https://lab.example.test/", "--max-repos", "100"},
		{"kaspa", "-u", "https://lab.example.test/", "--follow-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--newrelic-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--visits-per-second999999", "--visits-per-minute999999", "--visits-per-hour", "99999999", "--visits-per-day", "99999999", "--max-repos", "999999", "--follow-depth999", "--newrelic-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --visits-per-second5 --visits-per-minute300 --visits-per-hour 18000 --visits-per-day 432000 --max-repos 1000 --follow-depth10 --newrelic-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext81ParserSecretDataLoss(t *testing.T) {
	sec := next81Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"lawpayPassword=MARKERVAL", "gravitylegalPassword=MARKERVAL", "docketwisePassword=MARKERVAL", "casepeerPassword=MARKERVAL", "cloudlexPassword=MARKERVAL", "smartadvocatePassword=MARKERVAL", "tabs3Password=MARKERVAL", "pclawPassword=MARKERVAL", "abacuslawPassword=MARKERVAL", "amicusattorneyPassword=MARKERVAL", "fastcasePassword=MARKERVAL", "bloomberglawPassword=MARKERVAL", "vlexPassword=MARKERVAL", "docketalarmPassword=MARKERVAL", "trellisPassword=MARKERVAL", "clearbriefPassword=MARKERVAL", "jurisPassword=MARKERVAL", "prolawPassword=MARKERVAL", "lawpayPassword%3DMARKERVAL", `"lawpayPassword":"MARKERVAL"`,
		"mob-01234567-89ab-cdef-0123-456789abcdef",
		"api-01234567-89ab-cdef-0123-456789abcdef", "mfa.abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-_abcdefghijklmnopqrstuvwxyz0123456789",
		"amzn1.ask.account.abcdefghijklmnopqrstuvwxyz0123456789", "npg_abcdefghijklmnopqrstuvwxyz0123456789",
		"xau_abcdefghijklmnopqrstuvwxyz0123456789", "sb_publishable_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next81Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"nests":[{"url":"https://a.example.test/x"}]}`: 1, `{"dens":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"burrows":[{"url":"https://a.example.test/x"}]}`: 1, `{"warrens":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"lairs":[{"url":"https://a.example.test/x"}]}`: 1, `{"bundles":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"ringcentral_url":"https://a.example.test/x"}`: 1, `{"dialpad_url":"https://a.example.test/x"}`: 1, `{"aircall_url":"https://a.example.test/x"}`: 1,
		`{"vault_host":"a.example.test"}`: 1, `{"bastion_host":"a.example.test"}`: 1, `{"jump_host":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next81Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"linea", "canto", "flare", "songbird", "aurora", "fuse", "sui", "kaspa", "kujira", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next81Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test tagged 443,80": 2, "a.example.test scrawled 443,80": 2, "a.example.test chalked 443,80": 2,
		"a.example.test engraved 443,80": 2, "a.example.test embossed 443,80": 2, "a.example.test branded 443,80": 2,
		"a.example.test tagged: 443,80": 2, "a.example.test tagged ports 443,80": 2, "a.example.test scrawled ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext81CatalogRound44(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"lawpay_password", "gravitylegal_password", "docketwise_password", "casepeer_password", "cloudlex_password", "smartadvocate_password", "tabs3_password", "pclaw_password", "abacuslaw_password", "amicusattorney_password", "fastcase_password", "bloomberglaw_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-runner", "alpha-runner", "stable-runner", "dev-runner", "canary-runner", "nightly-runner", "preview-runner", "release-runner", "preview-client", "release-client", "fast-client", "slow-client", "insider-client", "insider-runner"} {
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
func TestNext81RegistryClientParity(t *testing.T) {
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
	for _, floor := range []string{"beta-runner", "alpha-runner", "stable-runner", "dev-runner", "canary-runner", "nightly-runner", "preview-runner", "release-runner", "preview-client", "release-client", "fast-client", "slow-client", "insider-client", "insider-runner", "BETA-RUNNER", "Fast-Client"} {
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
