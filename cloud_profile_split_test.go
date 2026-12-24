package main

// Cloud profile split lint (fix-wave Lane C, 19 Dec 2026).
// Defect: main.go selected the SAME strategy profile
// "cloud-name-enum" at index 0 for two different runners
// (RunCloudEnum via discoverToolStatus, RunS3Enum via
// selectStrategy), so both drew the same seed and their
// strategy history mixed. The profile is now split into
// "cloud-enum" and "s3enum" in tools/strategy-profiles.json
// and each call site names its own profile. This test pins
// the call sites + profile entries, following the
// js_secrets_index_test.go pattern. It reads main.go and
// tools/strategy-profiles.json from the package directory.
//
// Known residual (out of Lane C scope, named not hidden):
// "doc-meta" is still selected twice at index 0 in
// cmdDiscover; a whole-main.go duplicate-pair lint would
// fail on it today, so this lint scopes to the cloud pair.

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestCloudProfileSplitCallSites(t *testing.T) {
	data, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	src := string(data)
	if strings.Contains(src, `"cloud-name-enum"`) {
		t.Fatal("main.go still selects the merged cloud-name-enum profile")
	}
	if !strings.Contains(src, `discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "cloud-enum", 0`) {
		t.Fatal("RunCloudEnum call site does not select the cloud-enum profile at index 0")
	}
	if !strings.Contains(src, `selectStrategy(strategyEng, strategyRunID, s.Target, "", "s3enum", "discover", 0)`) {
		t.Fatal("RunS3Enum call site does not select the s3enum profile at index 0")
	}
}

func TestCloudProfileSplitEntries(t *testing.T) {
	data, err := os.ReadFile("tools/strategy-profiles.json")
	if err != nil {
		t.Fatalf("read strategy-profiles.json: %v", err)
	}
	var doc struct {
		Tools []struct {
			Name    string   `json:"name"`
			Binary  string   `json:"binary"`
			Runner  string   `json:"runner"`
			Space   int      `json:"space"`
			Family  []string `json:"family"`
			Except  string   `json:"space_exception"`
			DimList []struct {
				Name   string   `json:"name"`
				Values []string `json:"values"`
			} `json:"dimensions"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("parse strategy-profiles.json: %v", err)
	}
	byName := map[string]int{}
	for i, tool := range doc.Tools {
		if _, dup := byName[tool.Name]; dup {
			t.Fatalf("duplicate strategy profile %q", tool.Name)
		}
		byName[tool.Name] = i
	}
	if _, ok := byName["cloud-name-enum"]; ok {
		t.Fatal("merged cloud-name-enum profile still present")
	}
	cloud, ok := byName["cloud-enum"]
	if !ok {
		t.Fatal("cloud-enum profile missing")
	}
	s3, ok := byName["s3enum"]
	if !ok {
		t.Fatal("s3enum profile missing")
	}
	if doc.Tools[cloud].Binary != "cloud_enum" || doc.Tools[cloud].Runner != "RunCloudEnum" {
		t.Fatalf("cloud-enum profile binary/runner = %q/%q", doc.Tools[cloud].Binary, doc.Tools[cloud].Runner)
	}
	if doc.Tools[s3].Binary != "s3enum" || doc.Tools[s3].Runner != "RunS3Enum" {
		t.Fatalf("s3enum profile binary/runner = %q/%q", doc.Tools[s3].Binary, doc.Tools[s3].Runner)
	}
	// Space must equal the dimension product (loader rule),
	// and neither profile may carry the tool-choice
	// dimension that merged them.
	for _, idx := range []int{cloud, s3} {
		tool := doc.Tools[idx]
		product := 1
		for _, d := range tool.DimList {
			if d.Name == "tool-choice" {
				t.Fatalf("%s still carries the merged tool-choice dimension", tool.Name)
			}
			product *= len(d.Values)
		}
		if product != tool.Space {
			t.Fatalf("%s space %d != dimension product %d", tool.Name, tool.Space, product)
		}
		if len(tool.Family) != 0 {
			t.Fatalf("%s family %v, want per-tool profile (empty family)", tool.Name, tool.Family)
		}
	}
}
