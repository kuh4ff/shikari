package tools

// NEXT68 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-25 (bigcommerce/framer/
//     bubble/retool/zapier/ifttt/workato/
//     celigo/boomi/mulesoft/apigee/
//     kong/postman/insomnia/swagger/
//     stoplight/readme/gitbook-password)
//     + header x-bigcommerce/x-framer/x-bubble/
//     x-retool/x-zapier/x-ifttt/x-workato/
//     x-celigo-password + URL-query/quoted-body
//     bigcommerce/framer/bubble/retool/zapier/
//     ifttt/workato/celigo/boomi/
//     mulesoft/apigee/kong_password.
//  2. Argv budget naye unit families: topics/producers/
//     brokers/consumers-per-second/minute/hour/day,
//     max-topics/topic-limit, max-producers/
//     producer-limit, span-depth/max-span-depth,
//     duckdb/trino/presto/druid-timeout,
//     glued samet.
//  3. Parser secret round-26 camelCase (bigcommerce/
//     framer/bubble/retool/zapier/ifttt/
//     workato/celigo/boomi/mulesoft/
//     apigee/kong/postman/insomnia/swagger/
//     stoplight/readme/gitbookPassword,
//     encoded/quoted parity) + provider PubNub sec-c-/Stytch
//     secret-test-/Appwrite standard_/Kong
//     kpat_/ReadMe rdme_ roop + songs/photos/lyrics/podcasts/
//     webinars/courses wrapper + favicon/screenshot/
//     og_url + frontend/relay/upstream_host key
//     + viber/sgnl/matrix/magnet/sms/
//     mailto/tel/threema/tox URL + port label/bare quote/
//     apostrophe/backtick.
//  4. Catalog round-31: source secret query key
//     bigcommerce/framer/bubble/retool/zapier/
//     ifttt/workato/celigo/boomi/
//     mulesoft/apigee/kong_password + float
//     beta/alpha/stable/dev/canary/nightly/preview/
//     release-topic + preview/release/fast/slow/
//     insider-broker + insider-topic. Ga/final/
//     recommended float policy named baki hai.
//  5. Registry runtime parity agla roop:
//     version_floor float topic/broker roop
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

func TestNext68CensusSach(t *testing.T) {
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

func next68Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext68ArgvSecretRound25(t *testing.T) {
	auto := next68Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{
		"bigcommerce-password", "framer-password",
		"bubble-password", "retool-password",
		"zapier-password", "ifttt-password",
		"workato-password", "celigo-password",
		"boomi-password", "mulesoft-password",
		"apigee-password", "kong-password",
		"postman-password", "insomnia-password",
		"swagger-password", "stoplight-password",
		"readme-password", "gitbook-password",
	} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{
		"X-Bigcommerce-Password", "X-Framer-Password",
		"X-Bubble-Password", "X-Retool-Password",
		"X-Zapier-Password", "X-Ifttt-Password",
		"X-Workato-Password", "X-Celigo-Password",
	} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, qq := range []string{
		"bigcommerce_password", "framer_password",
		"bubble_password", "retool_password",
		"zapier_password", "ifttt_password",
		"workato_password", "celigo_password",
		"boomi_password", "mulesoft_password",
		"apigee_password", "kong_password",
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
		{"httpx", "--bigcommerce-password", "env:BIGCOMMERCE_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--gitbook-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}

func TestNext68ArgvBudgetRound(t *testing.T) {
	auto := next68Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--topics-per-second", "999999"},
		{"--producers-per-second", "999999"},
		{"--brokers-per-second", "999999"},
		{"--consumers-per-second", "999999"},
		{"--topics-per-minute", "999999"},
		{"--producers-per-minute", "999999"},
		{"--brokers-per-minute", "999999"},
		{"--consumers-per-minute", "999999"},
		{"--topics-per-hour", "99999999"},
		{"--producers-per-hour", "99999999"},
		{"--brokers-per-hour", "99999999"},
		{"--consumers-per-hour", "99999999"},
		{"--topics-per-day", "99999999"},
		{"--producers-per-day", "99999999"},
		{"--brokers-per-day", "99999999"},
		{"--consumers-per-day", "99999999"},
		{"--max-topics", "999999"},
		{"--topic-limit", "999999"},
		{"--max-producers", "999999"},
		{"--producer-limit", "999999"},
		{"--span-depth", "999"},
		{"--max-span-depth", "999"},
		{"--duckdb-timeout", "999999"},
		{"--trino-timeout", "999999"},
		{"--presto-timeout", "999999"},
		{"--druid-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--topics-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--topics-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--topics-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--topics-per-day", "432000"},
		{"katana", "-u", "https://lab.example.test/", "--max-topics", "100"},
		{"katana", "-u", "https://lab.example.test/", "--span-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--duckdb-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx",
		[]string{"httpx", "--topics-per-second999999",
			"--topics-per-minute999999",
			"--topics-per-hour", "99999999",
			"--topics-per-day", "99999999",
			"--max-topics", "999999",
			"--span-depth999", "--duckdb-timeout999999"}, b)
	if strings.Join(rw, " ") !=
		"httpx --topics-per-second5 --topics-per-minute300 --topics-per-hour 18000 --topics-per-day 432000 --max-topics 1000 --span-depth10 --duckdb-timeout260" {
		t.Errorf("rewrite budget=%q, want second/minute/hour/day/limit/depth/timeout clamp", rw)
	}
}

func TestNext68ParserSecretDataLoss(t *testing.T) {
	sec := next68Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{
		"bigcommercePassword=MARKERVAL",
		"framerPassword=MARKERVAL",
		"bubblePassword=MARKERVAL",
		"retoolPassword=MARKERVAL",
		"zapierPassword=MARKERVAL",
		"iftttPassword=MARKERVAL",
		"workatoPassword=MARKERVAL",
		"celigoPassword=MARKERVAL",
		"boomiPassword=MARKERVAL",
		"mulesoftPassword=MARKERVAL",
		"apigeePassword=MARKERVAL",
		"kongPassword=MARKERVAL",
		"postmanPassword=MARKERVAL",
		"insomniaPassword=MARKERVAL",
		"swaggerPassword=MARKERVAL",
		"stoplightPassword=MARKERVAL",
		"readmePassword=MARKERVAL",
		"gitbookPassword=MARKERVAL",
		"bigcommercePassword%3DMARKERVAL",
		`"bigcommercePassword":"MARKERVAL"`,
		"sec-c-abcdefghijklmnopqrstuvwxyz012345",
		"secret-test-abcdefghijklmnopqrstuvwxyz012345",
		"standard_abcdefghijklmnopqrstuvwxyz012345",
		"kpat_abcdefghijklmnopqrstuvwxyz012345",
		"rdme_abcdefghijklmnopqrstuvwxyz012345",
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
	jf := next68Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"songs":[{"url":"https://a.example.test/x"}]}`:    1,
		`{"photos":[{"url":"https://a.example.test/x"}]}`:   1,
		`{"lyrics":[{"url":"https://a.example.test/x"}]}`:   1,
		`{"podcasts":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"webinars":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"courses":[{"url":"https://a.example.test/x"}]}`:  1,
		`{"favicon_url":"https://a.example.test/x"}`:        1,
		`{"screenshot_url":"https://a.example.test/x"}`:     1,
		`{"og_url":"https://a.example.test/x"}`:             1,
		`{"frontend_host":"a.example.test"}`:                1,
		`{"relay_host":"a.example.test"}`:                   1,
		`{"upstream_host":"a.example.test"}`:                1,
		`{"url":"https://a.example.test/x"}`:                1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next68Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{
		"viber", "sgnl", "matrix",
		"magnet", "sms", "mailto",
		"tel", "threema", "tox",
		"https",
	} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 ||
			r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next68Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test ports=443\"80": 2,
		"a.example.test port=443\"80":  2,
		"a.example.test 443\"80":       2,
		"a.example.test ports=443'80":  2,
		"a.example.test port:443'80":   2,
		"a.example.test 443'80":        2,
		"a.example.test ports=443`80":  2,
		"a.example.test port:443`80":   2,
		"a.example.test 443`80":        2,
		"a.example.test:99999":         0,
		"a.example.test:443":           1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}

func TestNext68CatalogRound31(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{
		"bigcommerce_password", "framer_password",
		"bubble_password", "retool_password",
		"zapier_password", "ifttt_password",
		"workato_password", "celigo_password",
		"boomi_password", "mulesoft_password",
		"apigee_password", "kong_password",
	} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq +
			`=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want named reject", qq)
		}
	}
	for _, v := range []string{
		"beta-topic", "alpha-topic", "stable-topic",
		"dev-topic", "canary-topic", "nightly-topic",
		"preview-topic", "release-topic",
		"preview-broker", "release-broker", "fast-broker",
		"slow-broker", "insider-broker", "insider-topic",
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

func TestNext68RegistryRuntimeParity(t *testing.T) {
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
		"beta-topic", "alpha-topic", "stable-topic",
		"dev-topic", "canary-topic", "nightly-topic",
		"preview-topic", "release-topic",
		"preview-broker", "release-broker", "fast-broker",
		"slow-broker", "insider-broker", "insider-topic",
		"BETA-TOPIC", "Fast-Broker",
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
