package tools

import "testing"

// Batch09 P105-P116: contracts + generic parser real shapes
// (live lab 16 Dec 2026).
func TestBatch09Contracts(t *testing.T) {
	want := map[string]string{
		"gau": "archive-url-lines", "waybackurls": "archive-url-lines",
		"urlfinder": "archive-url-lines", "gospider": "crawl-url-lines",
		"hakrawler": "crawl-url-lines", "ffuf": "ffuf-lines",
		"dirsearch": "dirsearch-json", "nosqli": "nosqli-verdict-lines",
		"x8": "x8-lines", "arjun": "arjun-json", "gf": "gf-lines",
		"unfurl": "unfurl-lines",
	}
	for name, kind := range want {
		c, ok, err := ContractByName(name)
		if err != nil || !ok {
			t.Fatalf("%s contract missing: %v %v", name, ok, err)
		}
		if !c.FeedsHunt {
			t.Errorf("%s must feed hunt", name)
		}
		if c.ParserKind != kind {
			t.Errorf("%s parser=%s want %s", name, c.ParserKind, kind)
		}
		if len(c.Deps) == 0 {
			t.Errorf("%s deps empty", name)
		}
		if c.RateFlag == "" {
			t.Errorf("%s rate flag empty", name)
		}
	}
}

func TestBatch09Parsers(t *testing.T) {
	parse := func(name, raw string) []ParsedRecord {
		c, _, _ := ContractByName(name)
		return ParseToolOutput(c, raw)
	}
	// gospider JS line shape (live lab).
	recs := parse("gospider", "http://127.0.0.1:18099/\n[url] - [code-200] - http://127.0.0.1:18099/app.js\n")
	if len(recs) != 2 {
		t.Fatalf("gospider recs=%v", recs)
	}
	// ffuf bare words are path context, no invented host.
	recs = parse("ffuf", "admin\nlogin\n")
	if len(recs) != 2 || recs[0].Kind != KindContext || recs[0].Host != "" {
		t.Fatalf("ffuf recs=%v", recs)
	}
	// dirsearch JSON report.
	recs = parse("dirsearch", `{"info":{},"results":[{"url":"http://h/admin","status":200,"content-length":24}]}`)
	if len(recs) != 1 || recs[0].Fields["status"] != "200" {
		t.Fatalf("dirsearch recs=%v", recs)
	}
	// nosqli strong vs weak (weak fired on safe endpoint live).
	recs = parse("nosqli", "Found Error based NoSQL Injection:\n\tURL: http://h/item?id=1\n\tparam: id\n")
	if len(recs) != 1 || recs[0].Kind != KindCandidate {
		t.Fatalf("nosqli strong recs=%v", recs)
	}
	recs = parse("nosqli", "Found Get Parameter NoSQL Injection:\n\tURL: http://h/search?q=x\n\tparam: q\n")
	if len(recs) != 1 || recs[0].Kind != KindContext {
		t.Fatalf("nosqli weak must be context, recs=%v", recs)
	}
	// x8 real diff + summary lines.
	recs = parse("x8", "debug: page 143 -> 177 (-1,1 +1,1)\nadmin=true: page 143 -> 160 (-1,1 +1,1)\n\nGET http://h/search?q=x % debug, admin=true\n")
	if len(recs) != 2 {
		t.Fatalf("x8 recs=%v", recs)
	}
	// arjun list-shape params.
	recs = parse("arjun", `{"http://h/search":{"method":"GET","params":["q","debug"]}}`)
	if len(recs) != 2 || recs[0].Kind != KindParam {
		t.Fatalf("arjun recs=%v", recs)
	}
	// gf prefix + noise dropped.
	recs = parse("gf", "(standard input):https://h/search?q=1\nnoise line\n")
	if len(recs) != 1 {
		t.Fatalf("gf recs=%v", recs)
	}
	// unfurl keys/paths/apexes/formatted.
	recs = parse("unfurl", "debug\n/search\nexample.com\nhttps://example.com/search\n")
	kinds := map[string]int{}
	for _, r := range recs {
		kinds[r.Kind]++
	}
	if kinds[KindParam] != 1 || kinds[KindEndpoint] != 1 || kinds[KindContext] != 2 {
		t.Fatalf("unfurl recs=%v", recs)
	}
	// archive lines: warning noise dropped.
	recs = parse("gau", "level=warning msg=config\nhttps://h/a?id=1\n")
	if len(recs) != 1 {
		t.Fatalf("gau recs=%v", recs)
	}
}
