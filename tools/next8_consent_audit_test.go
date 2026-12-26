package tools

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// NEXT8: consent plan carries present names + resolution env
// snapshot so present-count variance is diffable from the
// bundle (hunt-next7 82/55/66 was undiagnosable).
func TestNext8ConsentPlanAuditSnapshot(t *testing.T) {
	bundled := t.TempDir()
	t.Setenv(BundledDirEnv, bundled)
	t.Setenv("PATH", t.TempDir())
	t.Setenv("SHIKARI_TOOLS_DIR", "/nonexistent-next8-tools")
	if err := os.WriteFile(filepath.Join(bundled, "presenttool"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	plats := []string{"linux/amd64", "windows/amd64"}
	cat := &Catalog{Version: 1, Tools: []Tool{
		{Name: "presenttool", Binary: "presenttool", Method: "go", Platforms: plats},
		{Name: "missinggo", Binary: "missinggo", Method: "go", Platforms: plats},
	}}
	contracts := []ToolContract{
		{Name: "presenttool", FeedsHunt: true, Trigger: "on-demand"},
		{Name: "missinggo", FeedsHunt: true, Trigger: "on-demand"},
	}
	plan, _, err := PlanInstallConsent(cat, contracts, "")
	if err != nil {
		t.Fatal(err)
	}
	if plan.Present != 1 || len(plan.PresentNames) != 1 || plan.PresentNames[0] != "presenttool" {
		t.Fatalf("present names = %v (present %d)", plan.PresentNames, plan.Present)
	}
	if plan.ToolsDirEnv != "/nonexistent-next8-tools" || plan.PathEnv == "" ||
		len(plan.ResolutionDirs) == 0 || plan.ResolutionDirs[0] != bundled {
		t.Fatalf("audit snapshot incomplete: dirs=%v path=%q toolsdir=%q",
			plan.ResolutionDirs, plan.PathEnv, plan.ToolsDirEnv)
	}
	if !strings.Contains(strings.Join(plan.ResolutionDirs, ","), "$PATH") {
		t.Fatalf("resolution dirs must name $PATH tail: %v", plan.ResolutionDirs)
	}
	// Deterministic: same env, same plan counts and names.
	plan2, _, err := PlanInstallConsent(cat, contracts, "")
	if err != nil || plan2.Present != plan.Present ||
		strings.Join(plan2.PresentNames, ",") != strings.Join(plan.PresentNames, ",") {
		t.Fatalf("plan not deterministic: %+v vs %+v", plan, plan2)
	}
}
