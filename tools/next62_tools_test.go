package tools

// NEXT62 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-19 (servicenow/workday/
//     netsuite/magento/woocommerce/drupal/joomla/
//     contentful/sanity/strapi/webflow/squarespace/
//     wix/figma/canva/miro/loom/zoom-password)
//     + header x-servicenow/x-workday/x-magento/
//     x-drupal/x-contentful/x-webflow/x-figma/
//     x-zoom-password + URL-query/quoted-body
//     servicenow/workday/magento/drupal/contentful/
//     webflow/figma/zoom/netsuite/joomla/strapi/
//     canva_password.
//  2. Argv budget naye unit families: videos/
//     downloads/uploads-per-second/minute/hour/day,
//     max-batches/batch-limit, max-queues/
//     queue-limit, max-categories/category-limit,
//     max-groups/group-limit, site-depth/
//     max-site-depth, snmp/mysql-timeout,
//     glued samet.
//  3. Parser secret round-20 camelCase (servicenow/
//     workday/netsuite/magento/woocommerce/drupal/
//     joomla/contentful/sanity/strapi/webflow/
//     squarespace/wix/figma/canva/miro/loom/zoom
//     Password, encoded/quoted parity) + provider
//     RubyGems rubygems+hex/NuGet oy2/Mailchimp hex-us/
//     Discord webhook + accounts/invoices/payments/
//     subscriptions/licenses/devices wrapper +
//     video/document/file_url + media/upload/
//     download_host key + aaas/aaa/cap/crid/dtn/fax/
//     iax2/jabber/msrp URL + port label/bare
//     percent/dollar.
//  4. Catalog round-25: source secret query key
//     servicenow/workday/magento/drupal/contentful/
//     webflow/figma/zoom/netsuite/joomla/strapi/
//     canva_password + float beta/alpha/stable/
//     dev/canary/nightly/preview/release-wave +
//     preview/release/fast/slow/insider-cohort +
//     insider-wave. Ga/final/recommended float
//     policy named baki hai.
//  5. Registry runtime parity agla roop:
//     version_floor float wave/cohort roop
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

func TestNext62CensusSach(t *testing.T) {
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

func next62Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext62ArgvSecretRound19(t *testing.T) {
	auto := next62Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{
		"servicenow-password",
		"workday-password",
		"netsuite-password",
		"magento-password",
		"woocommerce-password",
		"drupal-password",
		"joomla-password",
		"contentful-password",
		"sanity-password",
		"strapi-password",
		"webflow-password",
		"squarespace-password",
		"wix-password",
		"figma-password",
		"canva-password",
		"miro-password",
		"loom-password",
		"zoom-password",
	} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{
		"X-ServiceNow-Password",
		"X-Workday-Password",
		"X-Magento-Password",
		"X-Drupal-Password",
		"X-Contentful-Password",
		"X-Webflow-Password",
		"X-Figma-Password",
		"X-Zoom-Password",
	} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, qq := range []string{
		"servicenow_password",
		"workday_password",
		"magento_password",
		"drupal_password",
		"contentful_password",
		"webflow_password",
		"figma_password",
		"zoom_password",
		"netsuite_password",
		"joomla_password",
		"strapi_password",
		"canva_password",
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
		{"httpx", "--servicenow-password", "env:SERVICENOW_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--figma-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}

func TestNext62ArgvBudgetRound(t *testing.T) {
	auto := next62Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--videos-per-second", "999999"},
		{"--downloads-per-second", "999999"},
		{"--uploads-per-second", "999999"},
		{"--videos-per-minute", "999999"},
		{"--downloads-per-minute", "999999"},
		{"--uploads-per-minute", "999999"},
		{"--videos-per-hour", "99999999"},
		{"--downloads-per-hour", "99999999"},
		{"--uploads-per-hour", "99999999"},
		{"--videos-per-day", "99999999"},
		{"--downloads-per-day", "99999999"},
		{"--uploads-per-day", "99999999"},
		{"--max-batches", "999"},
		{"--batch-limit", "999"},
		{"--max-queues", "999"},
		{"--queue-limit", "999"},
		{"--max-categories", "999999"},
		{"--category-limit", "999999"},
		{"--max-groups", "999999"},
		{"--group-limit", "999999"},
		{"--site-depth", "999"},
		{"--max-site-depth", "999"},
		{"--snmp-timeout", "999999"},
		{"--mysql-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--videos-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--videos-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--videos-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--videos-per-day", "432000"},
		{"httpx", "-u", "https://lab.example.test/", "--max-batches", "5"},
		{"katana", "-u", "https://lab.example.test/", "--max-categories", "100"},
		{"katana", "-u", "https://lab.example.test/", "--site-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--snmp-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx",
		[]string{"httpx", "--videos-per-second999999",
			"--videos-per-minute999999",
			"--videos-per-hour", "99999999",
			"--videos-per-day", "99999999",
			"--max-batches999", "--max-categories", "999999",
			"--site-depth999", "--snmp-timeout999999"}, b)
	if strings.Join(rw, " ") !=
		"httpx --videos-per-second5 --videos-per-minute300 --videos-per-hour 18000 --videos-per-day 432000 --max-batches5 --max-categories 1000 --site-depth10 --snmp-timeout260" {
		t.Errorf("rewrite budget=%q, want second/minute/hour/day/par/limit/depth/timeout clamp", rw)
	}
}

func TestNext62ParserSecretDataLoss(t *testing.T) {
	sec := next62Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{
		"servicenowPassword=MARKERVAL",
		"workdayPassword=MARKERVAL",
		"netsuitePassword=MARKERVAL",
		"magentoPassword=MARKERVAL",
		"woocommercePassword=MARKERVAL",
		"drupalPassword=MARKERVAL",
		"joomlaPassword=MARKERVAL",
		"contentfulPassword=MARKERVAL",
		"sanityPassword=MARKERVAL",
		"strapiPassword=MARKERVAL",
		"webflowPassword=MARKERVAL",
		"squarespacePassword=MARKERVAL",
		"wixPassword=MARKERVAL",
		"figmaPassword=MARKERVAL",
		"canvaPassword=MARKERVAL",
		"miroPassword=MARKERVAL",
		"loomPassword=MARKERVAL",
		"zoomPassword=MARKERVAL",
		"servicenowPassword%3DMARKERVAL",
		`"servicenowPassword":"MARKERVAL"`,
		"rubygems0123456789abcdef0123456789abcdef0123456789abcdef",
		"oy2abcdefghijklmnopqrstuvwxyz0123456789abcdefg",
		"0123"+"456789abcdef0123456789abcdef-us14",
		"discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01234567",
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
	jf := next62Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"accounts":[{"url":"https://a.example.test/x"}]}`:      1,
		`{"invoices":[{"url":"https://a.example.test/x"}]}`:      1,
		`{"payments":[{"url":"https://a.example.test/x"}]}`:      1,
		`{"subscriptions":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"licenses":[{"url":"https://a.example.test/x"}]}`:      1,
		`{"devices":[{"url":"https://a.example.test/x"}]}`:       1,
		`{"video_url":"https://a.example.test/x"}`:               1,
		`{"document_url":"https://a.example.test/x"}`:            1,
		`{"file_url":"https://a.example.test/x"}`:                1,
		`{"media_host":"a.example.test"}`:                        1,
		`{"upload_host":"a.example.test"}`:                       1,
		`{"download_host":"a.example.test"}`:                     1,
		`{"url":"https://a.example.test/x"}`:                     1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next62Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{
		"aaas", "aaa", "cap",
		"crid", "dtn", "fax",
		"iax2", "jabber", "msrp",
		"https",
	} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 ||
			r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next62Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test ports=443%80": 2,
		"a.example.test port=443%80":  2,
		"a.example.test 443%80":       2,
		"a.example.test ports=443$80": 2,
		"a.example.test port:443$80":  2,
		"a.example.test 443$80":       2,
		"a.example.test:99999":        0,
		"a.example.test:443":          1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}

func TestNext62CatalogRound25(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{
		"servicenow_password",
		"workday_password",
		"magento_password",
		"drupal_password",
		"contentful_password",
		"webflow_password",
		"figma_password",
		"zoom_password",
		"netsuite_password",
		"joomla_password",
		"strapi_password",
		"canva_password",
	} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq +
			`=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want named reject", qq)
		}
	}
	for _, v := range []string{
		"beta-wave",
		"alpha-wave",
		"stable-wave",
		"dev-wave",
		"canary-wave",
		"nightly-wave",
		"preview-wave",
		"release-wave",
		"preview-cohort",
		"release-cohort",
		"fast-cohort",
		"slow-cohort",
		"insider-cohort",
		"insider-wave",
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

func TestNext62RegistryRuntimeParity(t *testing.T) {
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
		"beta-wave",
		"alpha-wave",
		"stable-wave",
		"dev-wave",
		"canary-wave",
		"nightly-wave",
		"preview-wave",
		"release-wave",
		"preview-cohort",
		"release-cohort",
		"fast-cohort",
		"slow-cohort",
		"insider-cohort",
		"insider-wave",
		"BETA-WAVE", "Fast-Cohort",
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
