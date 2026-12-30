package tools

// NEXT74 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit (kul 192 probe error line, census PASS):
//  1. Argv secret round-31 (opentable/resy/
//     sevenrooms/tripleseat/restaurant365/marginedge/xtrachef/
//     craftable/ctuit/aloha/micros/
//     revel/touchbistro/clover/shift4/
//     heartland/yelp/toast-password)
//     + header x-opentable/x-resy/x-sevenrooms/
//     x-tripleseat/x-restaurant365/x-marginedge/x-xtrachef/
//     x-craftable-password + URL-query/quoted-body
//     opentable/resy/sevenrooms/tripleseat/
//     restaurant365/marginedge/xtrachef/craftable/
//     ctuit/aloha/micros/revel_password.
//  2. Argv budget naye unit families: batches/
//     tokens/lines-per-second/minute/hour/day,
//     max-orders/order-limit/max-bookings/
//     booking-limit/max-payments/payment-limit/
//     max-invoices/invoice-limit, reply-depth/
//     max-reply-depth, dbt/iceberg/
//     delta/hudi-timeout, glued samet.
//  3. Parser secret round-32 camelCase (opentable/
//     resy/sevenrooms/tripleseat/restaurant365/
//     marginedge/xtrachef/craftable/ctuit/aloha/
//     micros/revel/touchbistro/clover/
//     shift4/heartland/yelp/toastPassword,
//     encoded/quoted parity) + provider amazon-amzn1/aws-FQoG/figma-figu/
//     trello-ATTA/fly-FlyV1/digitalocean-do.o1/
//     linear-lin_oauth roop + favourites/reactions/
//     upvotes/downvotes/reposts/saves wrapper +
//     vimeo/spotify/soundcloud_url + worker/agent/
//     runner_host key + celo/fantom/cronos/gnosis/
//     moonriver/astar/acala/bifrost/mantle URL + port
//     scanned/enumerated/mapped/fingerprinted/
//     profiled/surveyed label + scanned-colon/
//     scanned-ports/enumerated-ports do-label.
//     (Provider roop sab fresh chune, probe
//     FAIL se sabit hoga.)
//  4. Catalog round-37: source secret query key
//     opentable/resy/sevenrooms/tripleseat/
//     restaurant365/marginedge/xtrachef/craftable/
//     ctuit/aloha/micros/revel_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-rack + preview/release/
//     fast/slow/insider-host + insider-rack.
//     Ga/final/recommended float policy named baki.
//  5. Registry runtime parity agla roop:
//     version_floor float rack/host roop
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

func TestNext74CensusSach(t *testing.T) {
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
func next74Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext74ArgvSecretRound31(t *testing.T) {
	auto := next74Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"opentable-password", "resy-password", "sevenrooms-password", "tripleseat-password", "restaurant365-password", "marginedge-password", "xtrachef-password", "craftable-password", "ctuit-password", "aloha-password", "micros-password", "revel-password", "touchbistro-password", "clover-password", "shift4-password", "heartland-password", "yelp-password", "toast-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{"X-Opentable-Password", "X-Resy-Password", "X-Sevenrooms-Password", "X-Tripleseat-Password", "X-Restaurant365-Password", "X-Marginedge-Password", "X-Xtrachef-Password", "X-Craftable-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, qq := range []string{"opentable_password", "resy_password", "sevenrooms_password", "tripleseat_password", "restaurant365_password", "marginedge_password", "xtrachef_password", "craftable_password", "ctuit_password", "aloha_password", "micros_password", "revel_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want refuse", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--opentable-password", "env:OPENTABLE_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--toast-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext74ArgvBudgetRound(t *testing.T) {
	auto := next74Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--batches-per-second", "999999"}, {"--tokens-per-second", "999999"}, {"--lines-per-second", "999999"},
		{"--batches-per-minute", "999999"}, {"--tokens-per-minute", "999999"}, {"--lines-per-minute", "999999"},
		{"--batches-per-hour", "99999999"}, {"--tokens-per-hour", "99999999"}, {"--lines-per-hour", "99999999"},
		{"--batches-per-day", "99999999"}, {"--tokens-per-day", "99999999"}, {"--lines-per-day", "99999999"},
		{"--max-orders", "999999"}, {"--order-limit", "999999"}, {"--max-bookings", "999999"}, {"--booking-limit", "999999"},
		{"--max-payments", "999999"}, {"--payment-limit", "999999"}, {"--max-invoices", "999999"}, {"--invoice-limit", "999999"},
		{"--reply-depth", "999"}, {"--max-reply-depth", "999"},
		{"--dbt-timeout", "999999"}, {"--iceberg-timeout", "999999"}, {"--delta-timeout", "999999"}, {"--hudi-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--batches-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--batches-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--batches-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--batches-per-day", "432000"},
		{"katana", "-u", "https://lab.example.test/", "--max-orders", "100"},
		{"katana", "-u", "https://lab.example.test/", "--reply-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--dbt-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--batches-per-second999999", "--batches-per-minute999999", "--batches-per-hour", "99999999", "--batches-per-day", "99999999", "--max-orders", "999999", "--reply-depth999", "--dbt-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --batches-per-second5 --batches-per-minute300 --batches-per-hour 18000 --batches-per-day 432000 --max-orders 1000 --reply-depth10 --dbt-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext74ParserSecretDataLoss(t *testing.T) {
	sec := next74Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"opentablePassword=MARKERVAL", "resyPassword=MARKERVAL", "sevenroomsPassword=MARKERVAL", "tripleseatPassword=MARKERVAL", "restaurant365Password=MARKERVAL", "marginedgePassword=MARKERVAL", "xtrachefPassword=MARKERVAL", "craftablePassword=MARKERVAL", "ctuitPassword=MARKERVAL", "alohaPassword=MARKERVAL", "microsPassword=MARKERVAL", "revelPassword=MARKERVAL", "touchbistroPassword=MARKERVAL", "cloverPassword=MARKERVAL", "shift4Password=MARKERVAL", "heartlandPassword=MARKERVAL", "yelpPassword=MARKERVAL", "toastPassword=MARKERVAL", "opentablePassword%3DMARKERVAL", `"opentablePassword":"MARKERVAL"`,
		"amzn1.application-oa2-client.abcdefghijklmnopqrstuvwxyz012345", "FQoGZXIvYXdzEabcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ",
		"figu_abcdefghijklmnopqrstuvwxyz0123456789", "FlyV1abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ",
		"ATTAabcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ", "do.o1.abcdefghijklmnopqrstuvwxyz0123456789",
		"lin_oauth_abcdefghijklmnopqrstuvwxyz012345"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next74Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"favourites":[{"url":"https://a.example.test/x"}]}`: 1, `{"reactions":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"upvotes":[{"url":"https://a.example.test/x"}]}`: 1, `{"downvotes":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"reposts":[{"url":"https://a.example.test/x"}]}`: 1, `{"saves":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"vimeo_url":"https://a.example.test/x"}`: 1, `{"spotify_url":"https://a.example.test/x"}`: 1, `{"soundcloud_url":"https://a.example.test/x"}`: 1,
		`{"worker_host":"a.example.test"}`: 1, `{"agent_host":"a.example.test"}`: 1, `{"runner_host":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next74Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"celo", "fantom", "cronos", "gnosis", "moonriver", "astar", "acala", "bifrost", "mantle", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next74Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test scanned 443,80": 2, "a.example.test enumerated 443,80": 2, "a.example.test mapped 443,80": 2,
		"a.example.test fingerprinted 443,80": 2, "a.example.test profiled 443,80": 2, "a.example.test surveyed 443,80": 2,
		"a.example.test scanned: 443,80": 2, "a.example.test scanned ports 443,80": 2, "a.example.test enumerated ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext74CatalogRound37(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"opentable_password", "resy_password", "sevenrooms_password", "tripleseat_password", "restaurant365_password", "marginedge_password", "xtrachef_password", "craftable_password", "ctuit_password", "aloha_password", "micros_password", "revel_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-rack", "alpha-rack", "stable-rack", "dev-rack", "canary-rack", "nightly-rack", "preview-rack", "release-rack", "preview-host", "release-host", "fast-host", "slow-host", "insider-host", "insider-rack"} {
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
func TestNext74RegistryRuntimeParity(t *testing.T) {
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
	for _, floor := range []string{"beta-rack", "alpha-rack", "stable-rack", "dev-rack", "canary-rack", "nightly-rack", "preview-rack", "release-rack", "preview-host", "release-host", "fast-host", "slow-host", "insider-host", "insider-rack", "BETA-RACK", "Fast-Host"} {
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
