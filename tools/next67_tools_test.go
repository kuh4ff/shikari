package tools

// NEXT67 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-24 (braze/iterable/
//     customerio/klaviyo/mailchimp/sendinblue/drip/
//     activecampaign/convertkit/marketo/pardot/
//     eloqua/qualified/outreach/salesloft/
//     apollo/clearbit/zoominfo-password)
//     + header x-braze/x-iterable/x-customerio/
//     x-klaviyo/x-mailchimp/x-sendinblue/x-drip/
//     x-activecampaign-password + URL-query/quoted-body
//     braze/iterable/customerio/klaviyo/mailchimp/
//     sendinblue/drip/activecampaign/convertkit/
//     marketo/pardot/eloqua_password.
//  2. Argv budget naye unit families: replicas/instances/
//     containers/volumes-per-second/minute/hour/day,
//     max-buckets/bucket-limit, max-volumes/
//     volume-limit, node-depth/max-node-depth,
//     bigquery/snowflake/redshift/opensearch-timeout,
//     glued samet.
//  3. Parser secret round-25 camelCase (braze/
//     iterable/customerio/klaviyo/mailchimp/sendinblue/
//     drip/activecampaign/convertkit/marketo/
//     pardot/eloqua/qualified/outreach/salesloft/
//     apollo/clearbit/zoominfoPassword,
//     encoded/quoted parity) + provider Axiom xaat-/Flutterwave
//     FLWSECK_/Creem creem_/Midtrans
//     SB-Mid-server-/CoinGecko CG- roop + stories/poems/essays/novels/
//     plays/scripts wrapper + sprite/pattern/
//     texture_url + leader/follower/replica_host key
//     + tg/whatsapp/slack/discord/zoommtg/
//     skype/spotify/msteams/webex URL + port label/bare angle/
//     brace.
//  4. Catalog round-30: source secret query key
//     braze/iterable/customerio/klaviyo/mailchimp/
//     sendinblue/drip/activecampaign/convertkit/
//     marketo/pardot/eloqua_password + float
//     beta/alpha/stable/dev/canary/nightly/preview/
//     release-replica + preview/release/fast/slow/
//     insider-instance + insider-replica. Ga/final/
//     recommended float policy named baki hai.
//  5. Registry runtime parity agla roop:
//     version_floor float replica/instance roop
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

func TestNext67CensusSach(t *testing.T) {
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

func next67Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext67ArgvSecretRound24(t *testing.T) {
	auto := next67Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{
		"braze-password", "iterable-password",
		"customerio-password", "klaviyo-password",
		"mailchimp-password", "sendinblue-password",
		"drip-password", "activecampaign-password",
		"convertkit-password", "marketo-password",
		"pardot-password", "eloqua-password",
		"qualified-password", "outreach-password",
		"salesloft-password", "apollo-password",
		"clearbit-password", "zoominfo-password",
	} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{
		"X-Braze-Password", "X-Iterable-Password",
		"X-Customerio-Password", "X-Klaviyo-Password",
		"X-Mailchimp-Password", "X-Sendinblue-Password",
		"X-Drip-Password", "X-Activecampaign-Password",
	} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, qq := range []string{
		"braze_password", "iterable_password",
		"customerio_password", "klaviyo_password",
		"mailchimp_password", "sendinblue_password",
		"drip_password", "activecampaign_password",
		"convertkit_password", "marketo_password",
		"pardot_password", "eloqua_password",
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
		{"httpx", "--braze-password", "env:BRAZE_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--zoominfo-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}

func TestNext67ArgvBudgetRound(t *testing.T) {
	auto := next67Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--replicas-per-second", "999999"},
		{"--instances-per-second", "999999"},
		{"--containers-per-second", "999999"},
		{"--volumes-per-second", "999999"},
		{"--replicas-per-minute", "999999"},
		{"--instances-per-minute", "999999"},
		{"--containers-per-minute", "999999"},
		{"--volumes-per-minute", "999999"},
		{"--replicas-per-hour", "99999999"},
		{"--instances-per-hour", "99999999"},
		{"--containers-per-hour", "99999999"},
		{"--volumes-per-hour", "99999999"},
		{"--replicas-per-day", "99999999"},
		{"--instances-per-day", "99999999"},
		{"--containers-per-day", "99999999"},
		{"--volumes-per-day", "99999999"},
		{"--max-buckets", "999999"},
		{"--bucket-limit", "999999"},
		{"--max-volumes", "999999"},
		{"--volume-limit", "999999"},
		{"--node-depth", "999"},
		{"--max-node-depth", "999"},
		{"--bigquery-timeout", "999999"},
		{"--snowflake-timeout", "999999"},
		{"--redshift-timeout", "999999"},
		{"--opensearch-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--replicas-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--replicas-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--replicas-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--replicas-per-day", "432000"},
		{"katana", "-u", "https://lab.example.test/", "--max-buckets", "100"},
		{"katana", "-u", "https://lab.example.test/", "--node-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--bigquery-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx",
		[]string{"httpx", "--replicas-per-second999999",
			"--replicas-per-minute999999",
			"--replicas-per-hour", "99999999",
			"--replicas-per-day", "99999999",
			"--max-buckets", "999999",
			"--node-depth999", "--bigquery-timeout999999"}, b)
	if strings.Join(rw, " ") !=
		"httpx --replicas-per-second5 --replicas-per-minute300 --replicas-per-hour 18000 --replicas-per-day 432000 --max-buckets 1000 --node-depth10 --bigquery-timeout260" {
		t.Errorf("rewrite budget=%q, want second/minute/hour/day/limit/depth/timeout clamp", rw)
	}
}

func TestNext67ParserSecretDataLoss(t *testing.T) {
	sec := next67Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{
		"brazePassword=MARKERVAL",
		"iterablePassword=MARKERVAL",
		"customerioPassword=MARKERVAL",
		"klaviyoPassword=MARKERVAL",
		"mailchimpPassword=MARKERVAL",
		"sendinbluePassword=MARKERVAL",
		"dripPassword=MARKERVAL",
		"activecampaignPassword=MARKERVAL",
		"convertkitPassword=MARKERVAL",
		"marketoPassword=MARKERVAL",
		"pardotPassword=MARKERVAL",
		"eloquaPassword=MARKERVAL",
		"qualifiedPassword=MARKERVAL",
		"outreachPassword=MARKERVAL",
		"salesloftPassword=MARKERVAL",
		"apolloPassword=MARKERVAL",
		"clearbitPassword=MARKERVAL",
		"zoominfoPassword=MARKERVAL",
		"brazePassword%3DMARKERVAL",
		`"brazePassword":"MARKERVAL"`,
		"xaat-abcdefghijklmnopqrstuvwxyz012345",
		"FLWSECK_TEST-abcdefghijklmnopqrstuvwxyz012345",
		"creem_abcdefghijklmnopqrstuvwxyz012345",
		"SB-Mid-server-abcdefghijklmnopqrstuvwxyz012345",
		"CG-abcdefghijklmnopqrstuvwxyz0123456789",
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
	jf := next67Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"stories":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"poems":[{"url":"https://a.example.test/x"}]}`:   1,
		`{"essays":[{"url":"https://a.example.test/x"}]}`:  1,
		`{"novels":[{"url":"https://a.example.test/x"}]}`:  1,
		`{"plays":[{"url":"https://a.example.test/x"}]}`:   1,
		`{"scripts":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"sprite_url":"https://a.example.test/x"}`:        1,
		`{"pattern_url":"https://a.example.test/x"}`:       1,
		`{"texture_url":"https://a.example.test/x"}`:       1,
		`{"leader_host":"a.example.test"}`:                 1,
		`{"follower_host":"a.example.test"}`:               1,
		`{"replica_host":"a.example.test"}`:                1,
		`{"url":"https://a.example.test/x"}`:               1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next67Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{
		"tg", "whatsapp", "slack",
		"discord", "zoommtg", "skype",
		"spotify", "msteams", "webex",
		"https",
	} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 ||
			r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next67Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test ports=443<80": 2,
		"a.example.test port=443<80":  2,
		"a.example.test 443<80":       2,
		"a.example.test ports=443>80": 2,
		"a.example.test port:443>80":  2,
		"a.example.test 443>80":       2,
		"a.example.test ports=443{80": 2,
		"a.example.test port:443{80":  2,
		"a.example.test 443{80":       2,
		"a.example.test:99999":        0,
		"a.example.test:443":          1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}

func TestNext67CatalogRound30(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{
		"braze_password", "iterable_password",
		"customerio_password", "klaviyo_password",
		"mailchimp_password", "sendinblue_password",
		"drip_password", "activecampaign_password",
		"convertkit_password", "marketo_password",
		"pardot_password", "eloqua_password",
	} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq +
			`=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want named reject", qq)
		}
	}
	for _, v := range []string{
		"beta-replica", "alpha-replica", "stable-replica",
		"dev-replica", "canary-replica", "nightly-replica",
		"preview-replica", "release-replica",
		"preview-instance", "release-instance", "fast-instance",
		"slow-instance", "insider-instance", "insider-replica",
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

func TestNext67RegistryRuntimeParity(t *testing.T) {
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
		"beta-replica", "alpha-replica", "stable-replica",
		"dev-replica", "canary-replica", "nightly-replica",
		"preview-replica", "release-replica",
		"preview-instance", "release-instance", "fast-instance",
		"slow-instance", "insider-instance", "insider-replica",
		"BETA-REPLICA", "Fast-Instance",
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
