package tools

// NEXT60 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-17 (okta/auth0/keycloak/
//     onelogin/duo/slack/discord/telegram/twilio/
//     sendgrid/mailgun/stripe/paypal/shopify/
//     wordpress/salesforce/zendesk/snowflake-password)
//     + header x-okta/x-slack/x-stripe/x-twilio/
//     x-sendgrid/x-shopify/x-wordpress/x-snowflake-
//     password + URL-query/quoted-body okta/slack/
//     stripe/twilio/sendgrid/shopify/wordpress/
//     snowflake/auth0/keycloak/discord/telegram_
//     password.
//  2. Argv budget naye unit families: records/
//     images/documents-per-second/minute/hour/day,
//     max-pods/pod-limit, max-containers/container-
//     limit, max-keys/key-limit, max-values/value-
//     limit, path-depth/max-path-depth, pop3/nntp-
//     timeout, glued samet.
//  3. Parser secret round-18 camelCase (okta/auth0/
//     keycloak/onelogin/duo/slack/discord/telegram/
//     twilio/sendgrid/mailgun/stripe/paypal/shopify/
//     wordpress/salesforce/zendesk/snowflake Password,
//     encoded/quoted parity) + provider CFPAT-/
//     dt0c01./pat-na1-UUID/ck_+40hex + logs/events/
//     notifications/messages/comments/reviews wrapper
//     + logo/banner/thumbnail_url + web/mail/proxy_
//     host key + news/acap/scp/rsync/hg/spice/thrift/
//     im/pres URL + port label-colon/tilde/slash.
//  4. Catalog round-23: source secret query key
//     okta/slack/stripe/twilio/sendgrid/shopify/
//     wordpress/snowflake/auth0/keycloak/discord/
//     telegram_password + float beta/alpha/stable/
//     dev/canary/nightly/preview/release-lane +
//     preview/release/fast/slow/insider-band +
//     insider-slow. Ga/final/recommended float
//     policy named baki hai.
//  5. Registry runtime parity agla roop:
//     version_floor float lane/band roop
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

func TestNext60CensusSach(t *testing.T) {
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

func next60Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext60ArgvSecretRound17(t *testing.T) {
	auto := next60Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{
		"okta-password", "auth0-password", "keycloak-password",
		"onelogin-password", "duo-password", "slack-password",
		"discord-password", "telegram-password", "twilio-password",
		"sendgrid-password", "mailgun-password", "stripe-password",
		"paypal-password", "shopify-password", "wordpress-password",
		"salesforce-password", "zendesk-password", "snowflake-password",
	} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{
		"X-Okta-Password", "X-Slack-Password", "X-Stripe-Password",
		"X-Twilio-Password", "X-Sendgrid-Password", "X-Shopify-Password",
		"X-Wordpress-Password", "X-Snowflake-Password",
	} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, qq := range []string{
		"okta_password", "slack_password", "stripe_password",
		"twilio_password", "sendgrid_password", "shopify_password",
		"wordpress_password", "snowflake_password", "auth0_password",
		"keycloak_password", "discord_password", "telegram_password",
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
		{"httpx", "--okta-password", "env:OKTA_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--slack-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}

func TestNext60ArgvBudgetRound(t *testing.T) {
	auto := next60Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--records-per-second", "999999"},
		{"--images-per-second", "999999"},
		{"--documents-per-second", "999999"},
		{"--records-per-minute", "999999"},
		{"--images-per-minute", "999999"},
		{"--documents-per-minute", "999999"},
		{"--records-per-hour", "99999999"},
		{"--images-per-hour", "99999999"},
		{"--documents-per-hour", "99999999"},
		{"--records-per-day", "99999999"},
		{"--images-per-day", "99999999"},
		{"--documents-per-day", "99999999"},
		{"--max-pods", "999"},
		{"--pod-limit", "999"},
		{"--max-containers", "999"},
		{"--container-limit", "999"},
		{"--max-keys", "999999"},
		{"--key-limit", "999999"},
		{"--max-values", "999999"},
		{"--value-limit", "999999"},
		{"--path-depth", "999"},
		{"--max-path-depth", "999"},
		{"--pop3-timeout", "999999"},
		{"--nntp-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--records-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--records-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--records-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--records-per-day", "432000"},
		{"httpx", "-u", "https://lab.example.test/", "--max-pods", "5"},
		{"katana", "-u", "https://lab.example.test/", "--max-keys", "100"},
		{"katana", "-u", "https://lab.example.test/", "--path-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--pop3-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx",
		[]string{"httpx", "--records-per-second999999",
			"--records-per-minute999999",
			"--records-per-hour", "99999999",
			"--records-per-day", "99999999",
			"--max-pods999", "--max-keys", "999999",
			"--path-depth999", "--pop3-timeout999999"}, b)
	if strings.Join(rw, " ") !=
		"httpx --records-per-second5 --records-per-minute300 --records-per-hour 18000 --records-per-day 432000 --max-pods5 --max-keys 1000 --path-depth10 --pop3-timeout260" {
		t.Errorf("rewrite budget=%q, want second/minute/hour/day/par/limit/depth/timeout clamp", rw)
	}
}

func TestNext60ParserSecretDataLoss(t *testing.T) {
	sec := next60Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{
		"oktaPassword=MARKERVAL",
		"auth0Password=MARKERVAL",
		"keycloakPassword=MARKERVAL",
		"oneloginPassword=MARKERVAL",
		"duoPassword=MARKERVAL",
		"slackPassword=MARKERVAL",
		"discordPassword=MARKERVAL",
		"telegramPassword=MARKERVAL",
		"twilioPassword=MARKERVAL",
		"sendgridPassword=MARKERVAL",
		"mailgunPassword=MARKERVAL",
		"stripePassword=MARKERVAL",
		"paypalPassword=MARKERVAL",
		"shopifyPassword=MARKERVAL",
		"wordpressPassword=MARKERVAL",
		"salesforcePassword=MARKERVAL",
		"zendeskPassword=MARKERVAL",
		"snowflakePassword=MARKERVAL",
		"oktaPassword%3DMARKERVAL",
		`"oktaPassword":"MARKERVAL"`,
		"CFPAT-ABCDEFGHIJKLMNOPQRSTUVWX",
		"dt0c01.ABCDEFGHIJKLMNOPQRSTUVWX",
		"pat-"+"na1-123e4567-e89b-12d3-a456-426614174000",
		"ck_0123456789abcdef0123456789abcdef01234567",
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
	jf := next60Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"logs":[{"url":"https://a.example.test/x"}]}`:          1,
		`{"events":[{"url":"https://a.example.test/x"}]}`:        1,
		`{"notifications":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"messages":[{"url":"https://a.example.test/x"}]}`:      1,
		`{"comments":[{"url":"https://a.example.test/x"}]}`:      1,
		`{"reviews":[{"url":"https://a.example.test/x"}]}`:       1,
		`{"logo_url":"https://a.example.test/x"}`:                1,
		`{"banner_url":"https://a.example.test/x"}`:              1,
		`{"thumbnail_url":"https://a.example.test/x"}`:           1,
		`{"web_host":"a.example.test"}`:                          1,
		`{"mail_host":"a.example.test"}`:                         1,
		`{"proxy_host":"a.example.test"}`:                        1,
		`{"url":"https://a.example.test/x"}`:                     1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next60Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{
		"news", "acap", "scp",
		"rsync", "hg", "spice",
		"thrift", "im", "pres",
		"https",
	} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 ||
			r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next60Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test ports=443:80": 2,
		"a.example.test port=443:80":  2,
		"a.example.test ports=443~80": 2,
		"a.example.test 443~80":       2,
		"a.example.test ports=443/80": 2,
		"a.example.test port:443/80":  2,
		"a.example.test:99999":        0,
		"a.example.test:443":          1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}

func TestNext60CatalogRound23(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{
		"okta_password", "slack_password", "stripe_password",
		"twilio_password", "sendgrid_password", "shopify_password",
		"wordpress_password", "snowflake_password", "auth0_password",
		"keycloak_password", "discord_password", "telegram_password",
	} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq +
			`=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want named reject", qq)
		}
	}
	for _, v := range []string{
		"beta-lane", "alpha-lane", "stable-lane",
		"dev-lane", "canary-lane", "nightly-lane",
		"preview-lane", "release-lane", "preview-band",
		"release-band", "fast-band", "slow-band",
		"insider-band", "insider-slow",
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

func TestNext60RegistryRuntimeParity(t *testing.T) {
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
		"beta-lane", "alpha-lane", "stable-lane",
		"dev-lane", "canary-lane", "nightly-lane",
		"preview-lane", "release-lane", "preview-band",
		"release-band", "fast-band", "slow-band",
		"insider-band", "insider-slow", "BETA-LANE",
		"Fast-Band",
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
