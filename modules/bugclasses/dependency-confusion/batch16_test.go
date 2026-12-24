package dependencyconfusion

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestBatch16SBOMShapes(t *testing.T) {
	dir := t.TempDir()
	sbom := `{"components":[
		{"name":"core","group":"@angular","version":"17"},
		{"name":"sdk","group":"@acme","version":"1.0"},
		{"name":"lodash","version":"4"},
		{"name":"sdk","group":"@acme","version":"1.0"}
	],"packages":[{"name":"@acme/internal-lib","version":"2"}]}`
	if err := os.WriteFile(filepath.Join(dir, "sbom.json"), []byte(sbom), 0o644); err != nil {
		t.Fatal(err)
	}
	old := sbomPath
	sbomPath = filepath.Join(dir, "sbom.json")
	defer func() { sbomPath = old }()
	got, _ := Hunter{}.Run(nil, discovery.Inventory{}, &core.Scope{Target: "x.example"})
	if len(got) != 1 || !strings.Contains(got[0].Proof, "@acme/sdk@1.0") || !strings.Contains(got[0].Proof, "@acme/internal-lib@2") {
		t.Fatalf("group/spdx/dedup wrong: %+v", got)
	}
	if strings.Contains(got[0].Proof, "@angular") {
		t.Fatalf("known-public scope listed: %s", got[0].Proof)
	}
	// Corrupt SBOM is inconclusive, not "not present".
	if err := os.WriteFile(filepath.Join(dir, "sbom.json"), []byte("{nope"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, skips := Hunter{}.Run(nil, discovery.Inventory{}, &core.Scope{Target: "x.example"})
	if len(got) != 0 || len(skips) == 0 || !strings.Contains(skips[0], "inconclusive") {
		t.Fatalf("corrupt sbom wrong: %+v %v", got, skips)
	}
}
