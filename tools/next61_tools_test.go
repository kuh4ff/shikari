package tools

// NEXT61 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-18 (hubspot/intercom/
//     freshdesk/linear/notion/airtable/asana/trello/
//     clickup/basecamp/wrike/smartsheet/monday/crisp/
//     pipedrive/zoho/freshworks/gorgias-password)
//     + header x-hubspot/x-linear/x-notion/x-airtable/
//     x-asana/x-trello/x-monday/x-zoho-password
//     + URL-query/quoted-body hubspot/linear/notion/
//     airtable/asana/trello/monday/crisp/pipedrive/
//     zoho/intercom/freshdesk_password.
//  2. Argv budget naye unit families: rows/entries/
//     emails-per-second/minute/hour/day, max-shards/
//     shard-limit, max-partitions/partition-limit,
//     max-tags/tag-limit, max-labels/label-limit,
//     url-depth/max-url-depth, telnet/rdp-timeout,
//     glued samet.
//  3. Parser secret round-19 camelCase (hubspot/
//     intercom/freshdesk/linear/notion/airtable/
//     asana/trello/clickup/basecamp/wrike/smartsheet/
//     monday/crisp/pipedrive/zoho/freshworks/gorgias
//     Password, encoded/quoted parity) + provider
//     Airtable pat/Amazon amzn.mws/Braintree
//     access_token$production$/Grafana glc_ +
//     tickets/projects/customers/orders/products/
//     users wrapper + cover/photo/icon_url +
//     cdn/static/assets_host key + cvs/finger/whois/
//     mms/tn3270/wais/prospero/sieve/icap URL +
//     port label/bare caret/star.
//  4. Catalog round-24: source secret query key
//     hubspot/linear/notion/airtable/asana/trello/
//     monday/crisp/pipedrive/zoho/intercom/
//     freshdesk_password + float beta/alpha/stable/
//     dev/canary/nightly/preview/release-tier +
//     preview/release/fast/slow/insider-grade +
//     insider-preview. Ga/final/recommended float
//     policy named baki hai.
//  5. Registry runtime parity agla roop:
//     version_floor float tier/grade roop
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

func TestNext61CensusSach(t *testing.T) {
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

func next61Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext61ArgvSecretRound18(t *testing.T) {
	auto := next61Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{
		"hubspot-password",
		"intercom-password",
		"freshdesk-password",
		"linear-password",
		"notion-password",
		"airtable-password",
		"asana-password",
		"trello-password",
		"clickup-password",
		"basecamp-password",
		"wrike-password",
		"smartsheet-password",
		"monday-password",
		"crisp-password",
		"pipedrive-password",
		"zoho-password",
		"freshworks-password",
		"gorgias-password",
	} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{
		"X-Hubspot-Password", "X-Linear-Password", "X-Notion-Password", "X-Airtable-Password", "X-Asana-Password", "X-Trello-Password", "X-Monday-Password", "X-Zoho-Password",
	} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, qq := range []string{
		"hubspot_password",
		"linear_password",
		"notion_password",
		"airtable_password",
		"asana_password",
		"trello_password",
		"monday_password",
		"crisp_password",
		"pipedrive_password",
		"zoho_password",
		"intercom_password",
		"freshdesk_password",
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
		{"httpx", "--hubspot-password", "env:HUBSPOT_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--linear-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}

func TestNext61ArgvBudgetRound(t *testing.T) {
	auto := next61Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--rows-per-second", "999999"},
		{"--entries-per-second", "999999"},
		{"--emails-per-second", "999999"},
		{"--rows-per-minute", "999999"},
		{"--entries-per-minute", "999999"},
		{"--emails-per-minute", "999999"},
		{"--rows-per-hour", "99999999"},
		{"--entries-per-hour", "99999999"},
		{"--emails-per-hour", "99999999"},
		{"--rows-per-day", "99999999"},
		{"--entries-per-day", "99999999"},
		{"--emails-per-day", "99999999"},
		{"--max-shards", "999"},
		{"--shard-limit", "999"},
		{"--max-partitions", "999"},
		{"--partition-limit", "999"},
		{"--max-tags", "999999"},
		{"--tag-limit", "999999"},
		{"--max-labels", "999999"},
		{"--label-limit", "999999"},
		{"--url-depth", "999"},
		{"--max-url-depth", "999"},
		{"--telnet-timeout", "999999"},
		{"--rdp-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--rows-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--rows-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--rows-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--rows-per-day", "432000"},
		{"httpx", "-u", "https://lab.example.test/", "--max-shards", "5"},
		{"katana", "-u", "https://lab.example.test/", "--max-tags", "100"},
		{"katana", "-u", "https://lab.example.test/", "--url-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--telnet-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx",
		[]string{"httpx", "--rows-per-second999999",
			"--rows-per-minute999999",
			"--rows-per-hour", "99999999",
			"--rows-per-day", "99999999",
			"--max-shards999", "--max-tags", "999999",
			"--url-depth999", "--telnet-timeout999999"}, b)
	if strings.Join(rw, " ") !=
		"httpx --rows-per-second5 --rows-per-minute300 --rows-per-hour 18000 --rows-per-day 432000 --max-shards5 --max-tags 1000 --url-depth10 --telnet-timeout260" {
		t.Errorf("rewrite budget=%q, want second/minute/hour/day/par/limit/depth/timeout clamp", rw)
	}
}

func TestNext61ParserSecretDataLoss(t *testing.T) {
	sec := next61Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{
		"hubspotPassword=MARKERVAL", "intercomPassword=MARKERVAL", "freshdeskPassword=MARKERVAL", "linearPassword=MARKERVAL", "notionPassword=MARKERVAL", "airtablePassword=MARKERVAL", "asanaPassword=MARKERVAL", "trelloPassword=MARKERVAL", "clickupPassword=MARKERVAL", "basecampPassword=MARKERVAL", "wrikePassword=MARKERVAL", "smartsheetPassword=MARKERVAL", "mondayPassword=MARKERVAL", "crispPassword=MARKERVAL", "pipedrivePassword=MARKERVAL", "zohoPassword=MARKERVAL", "freshworksPassword=MARKERVAL", "gorgiasPassword=MARKERVAL",
		"hubspotPassword%3DMARKERVAL",
		`"hubspotPassword":"MARKERVAL"`,
		"patA"+"BCDEFGHIJKLMN.0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"amzn.mws.123e4567-e89b-12d3-a456-426614174000",
		"access_token$production$0123456789abcdef$0123456789abcdef0123456789abcdef",
		"glc_ABCDEFGHIJKLMNOPQRSTUVWX",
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
	jf := next61Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"tickets":[{"url":"https://a.example.test/x"}]}`:   1,
		`{"projects":[{"url":"https://a.example.test/x"}]}`:  1,
		`{"customers":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"orders":[{"url":"https://a.example.test/x"}]}`:    1,
		`{"products":[{"url":"https://a.example.test/x"}]}`:  1,
		`{"users":[{"url":"https://a.example.test/x"}]}`:     1,
		`{"cover_url":"https://a.example.test/x"}`:           1,
		`{"photo_url":"https://a.example.test/x"}`:           1,
		`{"icon_url":"https://a.example.test/x"}`:            1,
		`{"cdn_host":"a.example.test"}`:                      1,
		`{"static_host":"a.example.test"}`:                   1,
		`{"assets_host":"a.example.test"}`:                   1,
		`{"url":"https://a.example.test/x"}`:                 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next61Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{
		"cvs", "finger", "whois",
		"mms", "tn3270", "wais",
		"prospero", "sieve", "icap",
		"https",
	} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 ||
			r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next61Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test ports=443^80": 2,
		"a.example.test port=443^80":  2,
		"a.example.test 443^80":       2,
		"a.example.test ports=443*80": 2,
		"a.example.test port:443*80":  2,
		"a.example.test 443*80":       2,
		"a.example.test:99999":        0,
		"a.example.test:443":          1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}

func TestNext61CatalogRound24(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{
		"hubspot_password",
		"linear_password",
		"notion_password",
		"airtable_password",
		"asana_password",
		"trello_password",
		"monday_password",
		"crisp_password",
		"pipedrive_password",
		"zoho_password",
		"intercom_password",
		"freshdesk_password",
	} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq +
			`=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want named reject", qq)
		}
	}
	for _, v := range []string{
		"beta-tier",
		"alpha-tier",
		"stable-tier",
		"dev-tier",
		"canary-tier",
		"nightly-tier",
		"preview-tier",
		"release-tier",
		"preview-grade",
		"release-grade",
		"fast-grade",
		"slow-grade",
		"insider-grade",
		"insider-preview",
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

func TestNext61RegistryRuntimeParity(t *testing.T) {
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
		"beta-tier",
		"alpha-tier",
		"stable-tier",
		"dev-tier",
		"canary-tier",
		"nightly-tier",
		"preview-tier",
		"release-tier",
		"preview-grade",
		"release-grade",
		"fast-grade",
		"slow-grade",
		"insider-grade",
		"insider-preview",
		"BETA-TIER", "Fast-Grade",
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
