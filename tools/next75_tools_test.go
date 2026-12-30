package tools

// NEXT75 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit (kul 192 probe error line, census PASS):
//  1. Argv secret round-32 (mindbody/vagaro/
//     fresha/booksy/boulevard/zenoti/mangomint/
//     glossgenius/schedulicity/acuity/calendly/
//     simplybook/setmore/appointy/timely/
//     phorest/salonbiz/millennium-password)
//     + header x-mindbody/x-vagaro/x-fresha/
//     x-booksy/x-boulevard/x-zenoti/x-mangomint/
//     x-glossgenius-password + URL-query/quoted-body
//     mindbody/vagaro/fresha/booksy/
//     boulevard/zenoti/mangomint/glossgenius/
//     schedulicity/acuity/calendly/simplybook_password.
//  2. Argv budget naye unit families: samples/
//     workers/threads-per-second/minute/hour/day,
//     max-guests/guest-limit/max-visitors/
//     visitor-limit/max-customers/customer-limit/
//     max-patients/patient-limit, category-depth/
//     max-category-depth, databricks/superset/
//     metabase/looker-timeout, glued samet.
//  3. Parser secret round-33 camelCase (mindbody/
//     vagaro/fresha/booksy/boulevard/
//     zenoti/mangomint/glossgenius/schedulicity/acuity/
//     calendly/simplybook/setmore/appointy/
//     timely/phorest/salonbiz/millenniumPassword,
//     encoded/quoted parity) + provider brave-BSA/launchdarkly-sdk-uuid/
//     flagsmith-ser./newrelic-NRJS/dynatrace-
//     dt0s16/healthchecks-hc-ping/scaleway-
//     SCWSECRET roop + highlights/collections/
//     galleries/workspaces/teams/organizations wrapper +
//     tiktok/instagram/facebook_url + cache/queue/
//     broker_host key + zksync/scroll/blast/manta/
//     taiko/fraxtal/kroma/metis/boba URL + port
//     probed/tested/checked/audited/
//     inspected/examined label + probed-colon/
//     probed-ports/tested-ports do-label.
//     (Provider roop sab fresh chune, probe
//     FAIL se sabit hoga.)
//  4. Catalog round-38: source secret query key
//     mindbody/vagaro/fresha/booksy/
//     boulevard/zenoti/mangomint/glossgenius/
//     schedulicity/acuity/calendly/simplybook_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-blade + preview/release/
//     fast/slow/insider-chassis + insider-blade.
//     Ga/final/recommended float policy named baki.
//  5. Registry runtime parity agla roop:
//     version_floor float blade/chassis roop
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

func TestNext75CensusSach(t *testing.T) {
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
func next75Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext75ArgvSecretRound32(t *testing.T) {
	auto := next75Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"mindbody-password", "vagaro-password", "fresha-password", "booksy-password", "boulevard-password", "zenoti-password", "mangomint-password", "glossgenius-password", "schedulicity-password", "acuity-password", "calendly-password", "simplybook-password", "setmore-password", "appointy-password", "timely-password", "phorest-password", "salonbiz-password", "millennium-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{"X-Mindbody-Password", "X-Vagaro-Password", "X-Fresha-Password", "X-Booksy-Password", "X-Boulevard-Password", "X-Zenoti-Password", "X-Mangomint-Password", "X-Glossgenius-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, qq := range []string{"mindbody_password", "vagaro_password", "fresha_password", "booksy_password", "boulevard_password", "zenoti_password", "mangomint_password", "glossgenius_password", "schedulicity_password", "acuity_password", "calendly_password", "simplybook_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want refuse", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--mindbody-password", "env:MINDBODY_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--millennium-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext75ArgvBudgetRound(t *testing.T) {
	auto := next75Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--samples-per-second", "999999"}, {"--workers-per-second", "999999"}, {"--threads-per-second", "999999"},
		{"--samples-per-minute", "999999"}, {"--workers-per-minute", "999999"}, {"--threads-per-minute", "999999"},
		{"--samples-per-hour", "99999999"}, {"--workers-per-hour", "99999999"}, {"--threads-per-hour", "99999999"},
		{"--samples-per-day", "99999999"}, {"--workers-per-day", "99999999"}, {"--threads-per-day", "99999999"},
		{"--max-guests", "999999"}, {"--guest-limit", "999999"}, {"--max-visitors", "999999"}, {"--visitor-limit", "999999"},
		{"--max-customers", "999999"}, {"--customer-limit", "999999"}, {"--max-patients", "999999"}, {"--patient-limit", "999999"},
		{"--category-depth", "999"}, {"--max-category-depth", "999"},
		{"--databricks-timeout", "999999"}, {"--superset-timeout", "999999"}, {"--metabase-timeout", "999999"}, {"--looker-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--samples-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--samples-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--samples-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--samples-per-day", "432000"},
		{"katana", "-u", "https://lab.example.test/", "--max-guests", "100"},
		{"katana", "-u", "https://lab.example.test/", "--category-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--databricks-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--samples-per-second999999", "--samples-per-minute999999", "--samples-per-hour", "99999999", "--samples-per-day", "99999999", "--max-guests", "999999", "--category-depth999", "--databricks-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --samples-per-second5 --samples-per-minute300 --samples-per-hour 18000 --samples-per-day 432000 --max-guests 1000 --category-depth10 --databricks-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext75ParserSecretDataLoss(t *testing.T) {
	sec := next75Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"mindbodyPassword=MARKERVAL", "vagaroPassword=MARKERVAL", "freshaPassword=MARKERVAL", "booksyPassword=MARKERVAL", "boulevardPassword=MARKERVAL", "zenotiPassword=MARKERVAL", "mangomintPassword=MARKERVAL", "glossgeniusPassword=MARKERVAL", "schedulicityPassword=MARKERVAL", "acuityPassword=MARKERVAL", "calendlyPassword=MARKERVAL", "simplybookPassword=MARKERVAL", "setmorePassword=MARKERVAL", "appointyPassword=MARKERVAL", "timelyPassword=MARKERVAL", "phorestPassword=MARKERVAL", "salonbizPassword=MARKERVAL", "millenniumPassword=MARKERVAL", "mindbodyPassword%3DMARKERVAL", `"mindbodyPassword":"MARKERVAL"`,
		"BSAabcdefghijklmnopqrstuvwxyz0123456789", "sdk-01234567-89ab-cdef-0123-456789abcdef",
		"ser.abcdefghijklmnopqrstuvwxyz0123456789", "NRJS-abcdefghijklmnopqrstuvwxyz0123456789",
		"dt0s16.abcdefghijklmnopqrstuvwxyz0123456789", "hc-ping.com/01234567-89ab-cdef-0123-456789abcdef",
		"SCWSECRET-01234567-89ab-cdef-0123-456789abcdef"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next75Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"highlights":[{"url":"https://a.example.test/x"}]}`: 1, `{"collections":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"galleries":[{"url":"https://a.example.test/x"}]}`: 1, `{"workspaces":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"teams":[{"url":"https://a.example.test/x"}]}`: 1, `{"organizations":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"tiktok_url":"https://a.example.test/x"}`: 1, `{"instagram_url":"https://a.example.test/x"}`: 1, `{"facebook_url":"https://a.example.test/x"}`: 1,
		`{"cache_host":"a.example.test"}`: 1, `{"queue_host":"a.example.test"}`: 1, `{"broker_host":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next75Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"zksync", "scroll", "blast", "manta", "taiko", "fraxtal", "kroma", "metis", "boba", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next75Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test probed 443,80": 2, "a.example.test tested 443,80": 2, "a.example.test checked 443,80": 2,
		"a.example.test audited 443,80": 2, "a.example.test inspected 443,80": 2, "a.example.test examined 443,80": 2,
		"a.example.test probed: 443,80": 2, "a.example.test probed ports 443,80": 2, "a.example.test tested ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext75CatalogRound38(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"mindbody_password", "vagaro_password", "fresha_password", "booksy_password", "boulevard_password", "zenoti_password", "mangomint_password", "glossgenius_password", "schedulicity_password", "acuity_password", "calendly_password", "simplybook_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-blade", "alpha-blade", "stable-blade", "dev-blade", "canary-blade", "nightly-blade", "preview-blade", "release-blade", "preview-chassis", "release-chassis", "fast-chassis", "slow-chassis", "insider-chassis", "insider-blade"} {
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
func TestNext75RegistryRuntimeParity(t *testing.T) {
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
	for _, floor := range []string{"beta-blade", "alpha-blade", "stable-blade", "dev-blade", "canary-blade", "nightly-blade", "preview-blade", "release-blade", "preview-chassis", "release-chassis", "fast-chassis", "slow-chassis", "insider-chassis", "insider-blade", "BETA-BLADE", "Fast-Chassis"} {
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
