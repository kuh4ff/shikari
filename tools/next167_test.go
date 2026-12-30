package tools

// NEXT167 jq specific-flow pul tests: census flip
// 144->145 / generic-only 8->7 sirf chaaron hisse
// (precondition producer, dedicated parser, argv,
// bridge mint main package me) band hone par.

import (
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext167CensusSach(t *testing.T) {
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
	g, s, names := Next167JqGate()
	if g != 7 || s != 145 || strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("gate %d/%d %v", g, s, names)
	}
}

func TestNext167JqSeedSignalParserArgv(t *testing.T) {
	for _, id := range []string{
		"jq.f1-pipeline-glue-for-json",
		"jq.f2-hunter-query-over-session",
	} {
		tool, f := flowByID(t, SeedFlowRegistry(), id)
		if tool != "jq" {
			t.Fatalf("%s tool=%q", id, tool)
		}
		sigs := strings.Join(f.Preconditions.Signals, ",")
		if !strings.Contains(sigs, "file.staged:json-artifact") {
			t.Fatalf("%s signals=%v, want file.staged:json-artifact producer", id, f.Preconditions.Signals)
		}
		if f.Parser != "parseJqArtifactRows" ||
			FlowParserClass(f.Parser) != "dedicated" {
			t.Fatalf("%s parser=%q class=%q, want dedicated parseJqArtifactRows",
				id, f.Parser, FlowParserClass(f.Parser))
		}
		// Argv proof tailored allowlist query-id se
		// (flowrunlab pattern): f1 hosts, f2 urls.
		// Generic query-id allowlist reject karta hai.
		in := fullFlowArgvInput()
		in.Query = "hosts"
		if strings.Contains(id, ".f2-") {
			in.Query = "urls"
		}
		res, err := BuildFlowArgv(tool, f, in)
		if err != nil {
			t.Fatalf("%s argv build: %v", id, err)
		}
		argv := strings.Join(res.Argv, " ")
		if !strings.HasPrefix(argv, "jq ") ||
			!strings.Contains(argv, "staged/") {
			t.Fatalf("%s argv=%q, want jq + staged file consumption", id, argv)
		}
	}
}

func TestNext167JqParserShape(t *testing.T) {
	_, f := flowByID(t, SeedFlowRegistry(),
		"jq.f1-pipeline-glue-for-json")
	raw := "\"api.example.test\"\n" +
		"\"api.example.test\"\n" +
		"null\n" +
		"{\"host\":\"www.example.test\",\"token\":\"SECRETVAL\"}\n" +
		"{\"url\":\"https://example.test/a?id=1\"}\n" +
		"plain drift line\n"
	res := ParseFlowOutput("jq", f, raw)
	if len(res.Records) != 3 {
		t.Fatalf("records=%+v, want 3 (dup/null/drift 0)", res.Records)
	}
	for _, r := range res.Records {
		if r.Fields["class"] != "jq-artifact-row" {
			t.Fatalf("class=%q, want jq-artifact-row (%+v)", r.Fields["class"], r)
		}
		if strings.Contains(r.Value, "SECRETVAL") {
			t.Fatalf("secret record me ghusa: %+v", r)
		}
		for _, v := range r.Fields {
			if strings.Contains(v, "SECRETVAL") {
				t.Fatalf("secret field me ghusa: %+v", r)
			}
		}
	}
	// null-only = no-records, invent 0.
	res = ParseFlowOutput("jq", f, "null\n")
	if len(res.Records) != 0 {
		t.Fatalf("null records=%+v, want 0", res.Records)
	}
}
