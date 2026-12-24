package tools

import (
	"context"
	"errors"
	"runtime"
	"testing"
)

// The 19 Dec live run's genuine not-ran tools (33 distinct):
// 16 linux-only apt, 16 windows-installable, 1 catalog-only
// (msfconsole). Plan must route each class correctly on the
// OS the test runs on; on Linux the apt class is native.
func TestPlanMissingInstallLaneF(t *testing.T) {
	cat, err := DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	missing := []MissingEntry{
		{Tool: "sslscan", Reason: "tool-missing-wsl:kali-linux"},
		{Tool: "nikto", Reason: "tool-missing-wsl:kali-linux"},
		{Tool: "gxss", Reason: "tool-missing-windows"},
		{Tool: "gxss", Reason: "tool-missing-windows"}, // dup: distinct count
		{Tool: "msfconsole", Reason: "tool-missing-windows"},
		{Tool: "aircrack-ng", Reason: "tool-missing-wsl:kali-linux"},
		{Tool: "no-such-tool-xyz", Reason: "tool-missing-windows"},
	}
	plan := PlanMissingInstall(cat, missing)
	if _, ok := plan.Manual["msfconsole"]; !ok {
		t.Errorf("msfconsole must be manual/catalog-only named state: %+v", plan)
	}
	if _, ok := plan.Unknown["aircrack-ng"]; !ok {
		t.Errorf("aircrack-ng deleted from catalog must be unknown named state: %+v", plan)
	}
	if _, ok := plan.Unknown["no-such-tool-xyz"]; !ok {
		t.Errorf("unknown tool must be named, not dropped: %+v", plan)
	}
	installable := append(append([]string{}, plan.Windows...), plan.WSL...)
	seen := map[string]int{}
	for _, n := range installable {
		seen[n]++
	}
	if seen["gxss"] > 1 {
		t.Errorf("gxss planned %d times, want distinct 1 (or 0 if already present)", seen["gxss"])
	}
	if runtime.GOOS == "windows" {
		for _, n := range plan.Windows {
			if n == "sslscan" || n == "nikto" {
				t.Errorf("linux-only %s routed to windows install", n)
			}
		}
	}
}

func TestInstallMissingLaneF(t *testing.T) {
	plan := MissingPlan{
		Windows: []string{"gxss", "airixss"},
		WSL:     []string{"sslscan", "nikto"},
		Manual:  map[string]string{"msfconsole": "manual"},
		Unknown: map[string]string{},
	}
	res := InstallMissing(context.Background(), plan,
		func(name string) error {
			if name == "airixss" {
				return errors.New("download failed")
			}
			return nil
		},
		func(ctx context.Context, names []string) (map[string]string, error) {
			return map[string]string{"nikto": "apt: package not found"}, nil
		})
	if len(res.Installed) != 2 || len(res.Failed) != 2 {
		t.Fatalf("want 2 installed 2 failed distinct, got %+v", res)
	}
	if _, ok := res.Manual["msfconsole"]; !ok {
		t.Fatal("manual state must survive install run")
	}
}

// PlanWSLPack list pack: one apt run for the whole missing
// list (snippet in patch/SNIPPETS.md adds the list: case).
func TestPlanWSLPackListLaneF(t *testing.T) {
	cat, err := DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	planned, err := PlanWSLPack(cat, "list:sslscan,nikto,whatweb")
	if runtime.GOOS == "windows" {
		if err != nil {
			t.Fatalf("list pack: %v", err)
		}
		if len(planned) != 3 {
			t.Fatalf("want 3 distinct linux-only tools planned, got %d", len(planned))
		}
	} else if err == nil {
		// On Linux these tools are native, not linux-only:
		// the WSL list pack is a Windows path and must say so
		// by name instead of planning an empty install.
		t.Fatalf("list pack on %s planned %d, want named error", runtime.GOOS, len(planned))
	}
	if _, err := PlanWSLPack(cat, "list:no-such-tool-xyz"); err == nil {
		t.Fatal("list pack with unknown tool must error by name")
	}
}
