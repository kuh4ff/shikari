package tools

import (
	"strings"
	"testing"
)

// Batch10 P117-P128: contracts + generic parser real shapes
// (live lab 16 Dec 2026).
func TestBatch10Contracts(t *testing.T) {
	want := map[string]string{
		"qsreplace": "qsreplace-lines", "jsluice": "jsluice-jsonl",
		"page-fetch": "pagefetch-lines", "sourcemapper": "sourcemapper-lines",
		"subjs": "subjs-lines", "trufflehog": "trufflehog-jsonl",
		"bxss": "bxss-lines", "nuclei": "nuclei-jsonl",
		"afrog":   "afrog-json",
		"mapcidr": "mapcidr-lines", "s3enum": "s3enum-lines",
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

func TestBatch10Parsers(t *testing.T) {
	parse := func(name, raw string) []ParsedRecord {
		c, _, _ := ContractByName(name)
		return ParseToolOutput(c, raw)
	}
	if recs := parse("qsreplace", "http://h/search?q=[PAYLOAD]\nnoise\n"); len(recs) != 1 || recs[0].Kind != KindEndpoint {
		t.Fatalf("qsreplace recs=%v", recs)
	}
	if recs := parse("subjs", "http://h/app.js\nhttp://h/style.css\n"); len(recs) != 2 {
		t.Fatalf("subjs recs=%v", recs)
	}
	// jsluice: EXPR endpoint is context; secret value hashed.
	recs := parse("jsluice", "{\"url\":\"/api/users?id=1\",\"filename\":\"a.js\"}\n{\"url\":\"/api/EXPR\",\"filename\":\"a.js\"}\n{\"kind\":\"aws\",\"data\":{\"key\":\"AKIAIOSFODNN7EXAMPLE\"},\"filename\":\"a.js\"}\n")
	if len(recs) != 3 || recs[1].Kind != KindContext || recs[2].Kind != KindSecret {
		t.Fatalf("jsluice recs=%v", recs)
	}
	if strings.Contains(recs[2].Value, "AKIA") {
		t.Fatalf("jsluice secret value leaked: %v", recs[2])
	}
	// trufflehog: Raw hashed, never stored.
	recs = parse("trufflehog", "{\"DetectorName\":\"AWS\",\"Raw\":\"AKIAIOSFODNN7EXAMPLE\",\"Verified\":false}\n")
	if len(recs) != 1 || recs[0].Kind != KindSecret || strings.Contains(recs[0].Value, "AKIA") {
		t.Fatalf("trufflehog recs=%v", recs)
	}
	// bxss stdout is never a candidate.
	recs = parse("bxss", "http://h/search?q=payload\n")
	if len(recs) != 1 || recs[0].Kind != KindContext {
		t.Fatalf("bxss recs=%v", recs)
	}
	recs = parse("nuclei", "{\"template-id\":\"lab\",\"matched-at\":\"http://h/\",\"info\":{\"name\":\"Lab\",\"severity\":\"info\"}}\n")
	if len(recs) != 1 || recs[0].Kind != KindCandidate || recs[0].Fields["class"] != "lab" {
		t.Fatalf("nuclei recs=%v", recs)
	}
	// afrog is a JSON array, not JSONL.
	recs = parse("afrog", "[{\"target\":\"http://h\",\"fulltarget\":\"http://h/admin\",\"id\":\"poc-1\",\"info\":{\"name\":\"P\",\"severity\":\"high\"}}]")
	if len(recs) != 1 || recs[0].Value != "http://h/admin" {
		t.Fatalf("afrog recs=%v", recs)
	}
	// mapcidr IPs are context, never Host.
	recs = parse("mapcidr", "127.0.0.1\n127.0.0.2\nnot-an-ip\n")
	if len(recs) != 2 || recs[0].Kind != KindContext {
		t.Fatalf("mapcidr recs=%v", recs)
	}
	recs = parse("s3enum", "example-backup\nNot A Bucket\n")
	if len(recs) != 1 || recs[0].Kind != KindHost {
		t.Fatalf("s3enum recs=%v", recs)
	}
}
