package tools

import (
	"strings"
	"testing"
)

// Next9 cewl sach: live spider hai, offline-analysis nahi.
// Class flip + safe_note + denominator ek saath pin hai taaki
// registry reason phir "offline tool" jhooth na bole.
func TestNext9CewlClassTruth(t *testing.T) {
	flow, err := LoadFlow()
	if err != nil {
		t.Fatal(err)
	}
	var cewl *FlowEntry
	byClass := map[string]int{}
	for i := range flow.Tools {
		byClass[flow.Tools[i].Class]++
		if flow.Tools[i].Name == "cewl" {
			cewl = &flow.Tools[i]
		}
	}
	if cewl == nil || cewl.Class != FlowWebPipeline {
		t.Fatalf("cewl flow class = %+v, want web-pipeline", cewl)
	}
	if byClass[FlowWebPipeline] != 111 ||
		byClass[FlowOfflineAnalysis] != 14 ||
		byClass[FlowCatalogOnly] != 14 ||
		byClass[FlowNetwork] != 13 || len(flow.Tools) != 152 {
		t.Fatalf("denominator recount byClass=%v total=%d, want 111/14/14/13 of 152",
			byClass, len(flow.Tools))
	}
	if WebPipelineTools != 111 || NonWebByDesignTools != 41 {
		t.Fatalf("denominator constants %d/%d, want 111/41",
			WebPipelineTools, NonWebByDesignTools)
	}

	p, err := LoadPipelines()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range p.Tools {
		if e.Name == "cewl" {
			found = true
			if len(e.Invocations) != 1 ||
				!strings.Contains(strings.Join(e.Invocations[0].Argv, " "), "{base_url}") {
				t.Fatalf("cewl pipeline invocation = %+v", e.Invocations)
			}
		}
	}
	if !found {
		t.Fatal("cewl pipelines tools me nahi (flip adhoora)")
	}
	if _, excluded := p.Excluded("cewl"); excluded {
		t.Fatal("cewl ab bhi non_web_excluded me hai")
	}

	cat, err := DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range cat.Tools {
		if tool.Name != "cewl" {
			continue
		}
		if strings.Contains(tool.SafeNote, "sends no traffic") {
			t.Fatalf("cewl safe_note ab bhi jhooth: %q", tool.SafeNote)
		}
		if !strings.Contains(tool.SafeNote, "spider") {
			t.Fatalf("cewl safe_note spider sach nahi kehta: %q", tool.SafeNote)
		}
		return
	}
	t.Fatal("cewl catalog me nahi")
}
