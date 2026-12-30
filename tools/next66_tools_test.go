package tools

// NEXT66 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-23 (mixpanel/amplitude/
//     fullstory/hotjar/logrocket/posthog/plausible/
//     rudderstack/snowplow/chartbeat/parsely/
//     kissmetrics/woopra/crazyegg/mouseflow/
//     smartlook/optimizely/launchdarkly-password)
//     + header x-mixpanel/x-amplitude/x-fullstory/
//     x-hotjar/x-logrocket/x-posthog/x-plausible/
//     x-rudderstack-password + URL-query/quoted-body
//     mixpanel/amplitude/fullstory/hotjar/logrocket/
//     posthog/plausible/rudderstack/snowplow/
//     chartbeat/parsely/kissmetrics_password.
//  2. Argv budget naye unit families: shards/pods/
//     clusters/regions-per-second/minute/hour/day,
//     max-clusters/cluster-limit, max-regions/
//     region-limit, graph-depth/max-graph-depth,
//     cockroach/dynamodb/firestore/supabase-timeout,
//     glued samet.
//  3. Parser secret round-24 camelCase (mixpanel/
//     amplitude/fullstory/hotjar/logrocket/posthog/
//     plausible/rudderstack/snowplow/chartbeat/
//     parsely/kissmetrics/woopra/crazyegg/mouseflow/
//     smartlook/optimizely/launchdarklyPassword,
//     encoded/quoted parity) + provider Cerebras
//     csk-/RunPod rpa_/MercadoPago APP_USR-/Modal
//     ak-/as- roop + books/authors/chapters/volumes/
//     articles/posts wrapper + wallpaper/background/
//     hero_url + primary/secondary/failover_host key
//     + aim/apt/bitcoin/callto/dvb/ed2k/facetime/
//     feed/fish URL + port label/bare closing
//     paren/bracket/brace.
//  4. Catalog round-29: source secret query key
//     mixpanel/amplitude/fullstory/hotjar/logrocket/
//     posthog/plausible/rudderstack/snowplow/
//     chartbeat/parsely/kissmetrics_password + float
//     beta/alpha/stable/dev/canary/nightly/preview/
//     release-shard + preview/release/fast/slow/
//     insider-pod + insider-shard. Ga/final/
//     recommended float policy named baki hai.
//  5. Registry runtime parity agla roop:
//     version_floor float shard/pod roop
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

func TestNext66CensusSach(t *testing.T) {
	generic := map[string]bool{"host.live": true, "scope.root": true,
		"host.resolved": true, "host.candidate": true,
		"endpoint.selected": true, "url.corpus": true, "port.open": true}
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
		t.Fatalf("rows=%d tools=%d specific=%d, want 406/152/145 (move 0 sach)",
			rows, len(toolsSeen), len(specific))
	}
	var genericOnly []string
	for tool := range toolsSeen {
		if !specific[tool] {
			genericOnly = append(genericOnly, tool)
		}
	}
	sort.Strings(genericOnly)
	want := []string{"pdtm",
		"traceroute", "unew",
		"urlcrazy", "uro", "wget",
		"whois"}
	if strings.Join(genericOnly, ",") != strings.Join(want, ",") {
		t.Fatalf("generic-only=%v, want exact %v", genericOnly, want)
	}
	if c := CensusSeededFlows(); c.OfflineBudget != 78 || c.Auto != 274 ||
		c.Approve != 132 || c.Manual != 37 {
		t.Fatalf("census offline=%d auto=%d approve=%d manual=%d, want 78/274/132/37 (NEXT116 massdns conversion)",
			c.OfflineBudget, c.Auto, c.Approve, c.Manual)
	}
	cov := CountFlowArgvCoverage(SeedFlowRegistry(), fullFlowArgvInput())
	if cov.Built != 392 {
		t.Fatalf("built=%d gaps=%v, want 392 (NEXT116 massdns built) exact (pin flip 0)", cov.Built, cov.Gaps)
	}
	a := AuditFlowParsers(SeedFlowRegistry())
	if a.FlowsTotal != 443 || a.ToolsTotal != 152 || a.ParserBound != 406 {
		t.Fatalf("audit seed=%+v, want 443/152/405 pin flip 0", a)
	}
}

func next66Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext66ArgvSecretRound23(t *testing.T) {
	auto := next66Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{
		"mixpanel-password", "amplitude-password",
		"fullstory-password", "hotjar-password",
		"logrocket-password", "posthog-password",
		"plausible-password", "rudderstack-password",
		"snowplow-password", "chartbeat-password",
		"parsely-password", "kissmetrics-password",
		"woopra-password", "crazyegg-password",
		"mouseflow-password", "smartlook-password",
		"optimizely-password", "launchdarkly-password",
	} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{
		"X-Mixpanel-Password", "X-Amplitude-Password",
		"X-Fullstory-Password", "X-Hotjar-Password",
		"X-Logrocket-Password", "X-Posthog-Password",
		"X-Plausible-Password", "X-Rudderstack-Password",
	} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, qq := range []string{
		"mixpanel_password", "amplitude_password",
		"fullstory_password", "hotjar_password",
		"logrocket_password", "posthog_password",
		"plausible_password", "rudderstack_password",
		"snowplow_password", "chartbeat_password",
		"parsely_password", "kissmetrics_password",
	} {
		for _, argv := range [][]string{
			{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"},
			{"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"},
		} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want refuse", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--mixpanel-password", "env:MIXPANEL_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--launchdarkly-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}

func TestNext66ArgvBudgetRound(t *testing.T) {
	auto := next66Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--shards-per-second", "999999"},
		{"--pods-per-second", "999999"},
		{"--clusters-per-second", "999999"},
		{"--regions-per-second", "999999"},
		{"--shards-per-minute", "999999"},
		{"--pods-per-minute", "999999"},
		{"--clusters-per-minute", "999999"},
		{"--regions-per-minute", "999999"},
		{"--shards-per-hour", "99999999"},
		{"--pods-per-hour", "99999999"},
		{"--clusters-per-hour", "99999999"},
		{"--regions-per-hour", "99999999"},
		{"--shards-per-day", "99999999"},
		{"--pods-per-day", "99999999"},
		{"--clusters-per-day", "99999999"},
		{"--regions-per-day", "99999999"},
		{"--max-clusters", "999999"},
		{"--cluster-limit", "999999"},
		{"--max-regions", "999999"},
		{"--region-limit", "999999"},
		{"--graph-depth", "999"},
		{"--max-graph-depth", "999"},
		{"--cockroach-timeout", "999999"},
		{"--dynamodb-timeout", "999999"},
		{"--firestore-timeout", "999999"},
		{"--supabase-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--shards-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--shards-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--shards-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--shards-per-day", "432000"},
		{"katana", "-u", "https://lab.example.test/", "--max-clusters", "100"},
		{"katana", "-u", "https://lab.example.test/", "--graph-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--cockroach-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx",
		[]string{"httpx", "--shards-per-second999999",
			"--shards-per-minute999999",
			"--shards-per-hour", "99999999",
			"--shards-per-day", "99999999",
			"--max-clusters", "999999",
			"--graph-depth999", "--cockroach-timeout999999"}, b)
	if strings.Join(rw, " ") !=
		"httpx --shards-per-second5 --shards-per-minute300 --shards-per-hour 18000 --shards-per-day 432000 --max-clusters 1000 --graph-depth10 --cockroach-timeout260" {
		t.Errorf("rewrite budget=%q, want second/minute/hour/day/limit/depth/timeout clamp", rw)
	}
}

func TestNext66ParserSecretDataLoss(t *testing.T) {
	sec := next66Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{
		"mixpanelPassword=MARKERVAL",
		"amplitudePassword=MARKERVAL",
		"fullstoryPassword=MARKERVAL",
		"hotjarPassword=MARKERVAL",
		"logrocketPassword=MARKERVAL",
		"posthogPassword=MARKERVAL",
		"plausiblePassword=MARKERVAL",
		"rudderstackPassword=MARKERVAL",
		"snowplowPassword=MARKERVAL",
		"chartbeatPassword=MARKERVAL",
		"parselyPassword=MARKERVAL",
		"kissmetricsPassword=MARKERVAL",
		"woopraPassword=MARKERVAL",
		"crazyeggPassword=MARKERVAL",
		"mouseflowPassword=MARKERVAL",
		"smartlookPassword=MARKERVAL",
		"optimizelyPassword=MARKERVAL",
		"launchdarklyPassword=MARKERVAL",
		"mixpanelPassword%3DMARKERVAL",
		`"mixpanelPassword":"MARKERVAL"`,
		"csk-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKL",
		"rpa_abcdefghijklmnopqrstuvwxyz012345",
		"APP_USR-1234567890123456-010101-abcdef0123456789abcdef01234567-123456789",
		"ak-abcdefghijklmnopqrstuvwxyz0123456789",
		"as-abcdefghijklmnopqrstuvwxyz0123456789",
	} {
		raw := `{"url":"https://a.example.test/x","title":` +
			fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 ||
			strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") ||
			strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next66Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"books":[{"url":"https://a.example.test/x"}]}`:    1,
		`{"authors":[{"url":"https://a.example.test/x"}]}`:  1,
		`{"chapters":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"volumes":[{"url":"https://a.example.test/x"}]}`:  1,
		`{"articles":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"posts":[{"url":"https://a.example.test/x"}]}`:    1,
		`{"wallpaper_url":"https://a.example.test/x"}`:      1,
		`{"background_url":"https://a.example.test/x"}`:     1,
		`{"hero_url":"https://a.example.test/x"}`:           1,
		`{"primary_host":"a.example.test"}`:                 1,
		`{"secondary_host":"a.example.test"}`:               1,
		`{"failover_host":"a.example.test"}`:                1,
		`{"url":"https://a.example.test/x"}`:                1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next66Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{
		"aim", "apt", "bitcoin",
		"callto", "dvb", "ed2k",
		"facetime", "feed", "fish",
		"https",
	} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 ||
			r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next66Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test ports=443)80": 2,
		"a.example.test port=443)80":  2,
		"a.example.test 443)80":       2,
		"a.example.test ports=443]80": 2,
		"a.example.test port:443]80":  2,
		"a.example.test 443]80":       2,
		"a.example.test ports=443}80": 2,
		"a.example.test port:443}80":  2,
		"a.example.test 443}80":       2,
		"a.example.test:99999":        0,
		"a.example.test:443":          1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}

func TestNext66CatalogRound29(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{
		"mixpanel_password", "amplitude_password",
		"fullstory_password", "hotjar_password",
		"logrocket_password", "posthog_password",
		"plausible_password", "rudderstack_password",
		"snowplow_password", "chartbeat_password",
		"parsely_password", "kissmetrics_password",
	} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq +
			`=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want named reject", qq)
		}
	}
	for _, v := range []string{
		"beta-shard", "alpha-shard", "stable-shard",
		"dev-shard", "canary-shard", "nightly-shard",
		"preview-shard", "release-shard",
		"preview-pod", "release-pod", "fast-pod",
		"slow-pod", "insider-pod", "insider-shard",
	} {
		tc := `{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"` + v + `"}]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("version %q load ho gaya, want named reject", v)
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
		t.Fatalf("embedded catalog err=%v tools=%v, want 152 strict-clean", err, cat)
	}
}

func TestNext66RegistryRuntimeParity(t *testing.T) {
	mk := func() *FlowRegistry {
		f := ToolFlow{ID: "httpx.f1", Title: "t", Phase: "hunt", Gate: "auto",
			ArgvBuilder: "httpx.liveProbe", Parser: "parseHttpxJSON",
			Consumer:      "evidence",
			Preconditions: FlowPreconditions{Signals: []string{"host.live"}}}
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
	for _, floor := range []string{
		"beta-shard", "alpha-shard", "stable-shard",
		"dev-shard", "canary-shard", "nightly-shard",
		"preview-shard", "release-shard",
		"preview-pod", "release-pod", "fast-pod",
		"slow-pod", "insider-pod", "insider-shard",
		"BETA-SHARD", "Fast-Pod",
	} {
		reg := mk()
		reg.Sets[0].VersionFloor = floor
		if err := ValidateFlowRegistry(reg, catalog); err == nil {
			t.Errorf("version_floor %q validate clean, want reject", floor)
		}
		if d := SelectFlows(reg, FlowSignals{"host.live": 1},
			SelectOptions{}); len(d) != 1 || d[0].Selected {
			t.Errorf("version_floor %q select=%+v, want named blocked", floor, d)
		}
	}
	for _, floor := range []string{"v1.2.3", "1.2", "v1", "v1.2.3-beta.1+build.5", ""} {
		reg := mk()
		reg.Sets[0].VersionFloor = floor
		if err := ValidateFlowRegistry(reg, catalog); err != nil {
			t.Errorf("version_floor %q validate err=%v, want pass", floor, err)
		}
		if d := SelectFlows(reg, FlowSignals{"host.live": 1},
			SelectOptions{}); len(d) != 1 || !d[0].Selected {
			t.Errorf("version_floor %q select=%+v, want selected", floor, d)
		}
	}
	if err := ValidateFlowRegistry(SeedFlowRegistry(), catalog); err != nil {
		t.Errorf("seed registry err=%v, want pass", err)
	}
}
