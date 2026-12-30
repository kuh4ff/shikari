package tools

// NEXT116 generic-only P2 specific-signal wave (28 Dec 2026):
// waybackurls/urlfinder/massdns/cewl/assetfinder/findomain/
// sigsubs/subEX specific sirf producer+parser+argv proof par.
// Probe pehle FAIL sabit: census 133, signal generic, parser
// class/source khaali, variant argv union, massdns manual.

import (
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext116CensusSach(t *testing.T) {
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
		t.Fatalf("generic-only=%v, want %v", genericOnly, want)
	}
}

func next116Flow(t *testing.T, id string) (string, ToolFlow) {
	t.Helper()
	return flowByID(t, SeedFlowRegistry(), id)
}

func next116Signals(t *testing.T, id, want string) {
	t.Helper()
	_, f := next116Flow(t, id)
	if !strings.Contains(strings.Join(f.Preconditions.Signals, ","), want) {
		t.Fatalf("%s signals=%v, want %s producer", id, f.Preconditions.Signals, want)
	}
}

func TestNext116ArchiveParserShared(t *testing.T) {
	next116Signals(t, "waybackurls.f3-dated", "yield.thin")
	next116Signals(t, "urlfinder.f2-source-targeted-when-one", "endpoint.param:any")
	raw := "https://lab.example.test/item?id=3\n" +
		"https://lab.example.test/static/app.js\n" +
		"https://lab.example.test/backup.sql\n" +
		"https://lab.example.test/about\n"
	for _, tc := range []struct{ id, source string }{
		{"waybackurls.f3-dated", "waybackurls"},
		{"urlfinder.f2-source-targeted-when-one", "urlfinder"},
	} {
		tool, f := next116Flow(t, tc.id)
		res := ParseFlowOutput(tool, f, raw)
		if len(res.Records) != 4 {
			t.Fatalf("%s records=%+v, want 4 classified", tc.id, res.Records)
		}
		classes := map[string]bool{}
		for _, r := range res.Records {
			classes[r.Fields["class"]] = true
			if r.Fields["source"] != tc.source {
				t.Fatalf("%s record source=%q, want %s (%+v)", tc.id, r.Fields["source"], tc.source, r)
			}
		}
		for _, want := range []string{"archived-param", "archived-js", "archived-sensitive", "archived-plain"} {
			if !classes[want] {
				t.Fatalf("%s classes=%v, want %s", tc.id, classes, want)
			}
		}
	}
	a1 := lease2Argv(t, "urlfinder.f1-passive-url-discovery-multi")
	a2 := lease2Argv(t, "urlfinder.f2-source-targeted-when-one")
	if a1 == a2 || !strings.Contains(a2, "-s commoncrawl,alienvault") ||
		strings.Contains(a2, "waybackarchive") {
		t.Fatalf("urlfinder argv f1=%q f2=%q, want source variant bina wayback", a1, a2)
	}
}

func TestNext116MassdnsConversion(t *testing.T) {
	next116Signals(t, "massdns.f1-bulk-dns-resolution-backend", "host.candidate:permutation")
	tool, f := next116Flow(t, "massdns.f1-bulk-dns-resolution-backend")
	if f.Gate != "approve:dns" {
		t.Fatalf("massdns gate=%q, want approve:dns conversion (manual nahi)", f.Gate)
	}
	raw := "{\"name\":\"api.lab.example.test\",\"status\":\"NOERROR\",\"data\":{\"answers\":[{\"name\":\"api.lab.example.test.\",\"type\":\"A\",\"data\":\"93.184.216.34\"}]}}\n" +
		"{\"name\":\"old.lab.example.test\",\"status\":\"NXDOMAIN\",\"data\":{\"answers\":[{\"name\":\"old.lab.example.test.\",\"type\":\"CNAME\",\"data\":\"gone.provider.test.\"}]}}\n" +
		"www.lab.example.test. A 93.184.216.35\n"
	res := ParseFlowOutput(tool, f, raw)
	if len(res.Records) != 3 {
		t.Fatalf("massdns records=%+v, want 3 (JSON A + dangling + simple A)", res.Records)
	}
	var dangling, resolved int
	for _, r := range res.Records {
		if r.Fields["class"] == "dangling-cname" && r.Fields["cname"] == "gone.provider.test" {
			dangling++
		}
		if r.Fields["a"] != "" {
			resolved++
		}
	}
	if dangling != 1 || resolved != 2 {
		t.Fatalf("massdns dangling=%d resolved=%d records=%+v", dangling, resolved, res.Records)
	}
	built, err := BuildFlowArgv(tool, f, fullFlowArgvInput())
	if err != nil {
		t.Fatalf("massdns argv: %v", err)
	}
	argv := strings.Join(built.Argv, " ")
	if !strings.Contains(argv, "-o S") || !strings.Contains(argv, "-s 50") ||
		!strings.Contains(argv, "staged/resolvers.txt") {
		t.Fatalf("massdns argv=%q, want conversion -r resolvers -o S -s 50", argv)
	}
	if built.FlagsVerified {
		t.Fatalf("massdns FlagsVerified=true, binary absent hai -- unverified named rehna chahiye")
	}
}

func TestNext116CewlParserAndConsumer(t *testing.T) {
	next116Signals(t, "cewl.f1-target-derived-wordlist-from", "yield.thin")
	next116Signals(t, "gobuster.f1-dir-mode-wordlist-extensions", "wordlist.target-derived")
	tool, f := next116Flow(t, "cewl.f1-target-derived-wordlist-from")
	res := ParseFlowOutput(tool, f, "portal\ninvoice\nadmin\nsomeone@lab.example.test\n")
	if len(res.Records) != 1 {
		t.Fatalf("cewl records=%+v, want 1 summary (email drop)", res.Records)
	}
	r := res.Records[0]
	if r.Fields["class"] != "target-wordlist" || r.Fields["count"] != "3" {
		t.Fatalf("cewl record=%+v, want target-wordlist count=3", r)
	}
	if strings.Contains(r.Value, "@") {
		t.Fatalf("cewl record email leak: %+v", r)
	}
}

func TestNext116AssetfinderRelated(t *testing.T) {
	next116Signals(t, "assetfinder.f2-related-roots-mode-only", "scope.multi-root")
	tool, f := next116Flow(t, "assetfinder.f2-related-roots-mode-only")
	res := ParseFlowOutput(tool, f, "api.lab.example.test\nsibling.other.test\n")
	if len(res.Records) != 2 {
		t.Fatalf("assetfinder records=%+v, want 2", res.Records)
	}
	for _, r := range res.Records {
		if r.Fields["class"] != "assetfinder-host" || r.Fields["source"] != "assetfinder" {
			t.Fatalf("assetfinder record=%+v, want class+source", r)
		}
	}
	a1 := lease2Argv(t, "assetfinder.f1-always-on-union-root")
	a2 := lease2Argv(t, "assetfinder.f2-related-roots-mode-only")
	if !strings.Contains(a1, "--subs-only") || strings.Contains(a2, "--subs-only") || a1 == a2 {
		t.Fatalf("assetfinder argv f1=%q f2=%q, want f2 bina --subs-only (related roots)", a1, a2)
	}
}

func TestNext116FindomainKeySignalAndParser(t *testing.T) {
	next116Signals(t, "findomain.f3-token-gated-sources-when", "key:findomain-sources")
	tool, f := next116Flow(t, "findomain.f3-token-gated-sources-when")
	res := ParseFlowOutput(tool, f, "api.lab.example.test\n[FATAL] source failed\nNo subdomains found\nwww.lab.example.test\n")
	if len(res.Records) != 2 {
		t.Fatalf("findomain records=%+v, want 2 host (error line host nahi)", res.Records)
	}
	for _, r := range res.Records {
		if r.Fields["class"] != "findomain-host" || r.Fields["source"] != "findomain" {
			t.Fatalf("findomain record=%+v, want class+source", r)
		}
	}
}

func TestNext116SigsubsExcludeVariant(t *testing.T) {
	next116Signals(t, "sigsubs.f2-exclude-slow-sources-when", "yield.thin")
	tool, f := next116Flow(t, "sigsubs.f2-exclude-slow-sources-when")
	res := ParseFlowOutput(tool, f, "[ INF ] current list of the available 18 sources\napi.lab.example.test\n")
	if len(res.Records) != 1 || res.Records[0].Fields["class"] != "sigsubs-host" {
		t.Fatalf("sigsubs records=%+v, want 1 sigsubs-host (banner drop)", res.Records)
	}
	a1 := lease2Argv(t, "sigsubs.f1-passive-breadth-union-17")
	a2 := lease2Argv(t, "sigsubs.f2-exclude-slow-sources-when")
	if a1 == a2 || !strings.Contains(a2, "-sE chaos,github") {
		t.Fatalf("sigsubs argv f1=%q f2=%q, want -sE keyed-source exclude (help -sE/-sL sabit)", a1, a2)
	}
}

func TestNext116SubEXVariantAndBlocked(t *testing.T) {
	next116Signals(t, "subEX.f2-engine-targeted-when-one", "yield.thin")
	tool, f := next116Flow(t, "subEX.f2-engine-targeted-when-one")
	res := ParseFlowOutput(tool, f, "api.lab.example.test\n")
	if len(res.Records) != 1 || res.Records[0].Fields["class"] != "search-engine-host" {
		t.Fatalf("subEX records=%+v, want search-engine-host", res.Records)
	}
	blocked := ParseFlowOutput(tool, f, "captcha blocked by search engine\n")
	if len(blocked.Records) != 1 || blocked.Records[0].Fields["class"] != "scrape-blocked" {
		t.Fatalf("subEX blocked records=%+v, want scrape-blocked degraded naam (empty != clean)", blocked.Records)
	}
	a1 := lease2Argv(t, "subEX.f1-search-engine-scrape-paged")
	a2 := lease2Argv(t, "subEX.f2-engine-targeted-when-one")
	if a1 == a2 || !strings.Contains(a1, "-i 3") || !strings.Contains(a2, "-i 5") {
		t.Fatalf("subEX argv f1=%q f2=%q, want -i depth variant (engine flag help me absent named)", a1, a2)
	}
}
