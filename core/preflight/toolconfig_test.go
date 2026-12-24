package preflight

// Tests for the Batch 3 tool-config leg in the pre-flight engine:
// the engine resolves through keys.ToolConfigResolver (store →
// env → tool-config) when the caller wires it in, and reports
// the tool-config source on the row. A ValidatorFunc stands in
// for the vendor (no network). HOME is pointed at a temp dir
// (both HOME and USERPROFILE — Windows reads USERPROFILE, not
// HOME) so a real scan.yml in the operator's profile cannot
// leak into a missing-key assertion.

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"shikari/core/keys"
)

func toolconfigEngine(t *testing.T, st *keys.Store, v Validator) *Engine {
	t.Helper()
	eng := New(st, v)
	eng.Resolver = keys.ToolConfigResolver{Store: st}
	eng.Now = time.Now
	return eng
}

func writePreflightConfig(t *testing.T, home, rel, content string) {
	t.Helper()
	p := filepath.Join(home, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestPreflightToolConfigPrecedence(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	writePreflightConfig(t, home, filepath.Join(".config", "wpscan", "scan.yml"),
		"cli_options:\n  api_token: 'wpscan-fixture-token-from-config'\n")
	st := testStore(t)
	putEntry(t, st, "wpscan", &keys.Entry{Value: "wpscan-fixture-token-from-store"})
	t.Setenv("WPSCAN_API_TOKEN", "wpscan-fixture-token-from-env")
	captured := ""
	v := ValidatorFunc(func(ctx context.Context, id string, e keys.Entry) keys.Result {
		captured = e.Value
		return keys.Result{Status: keys.StatusOK, Detail: "ok (test validator)"}
	})
	eng := toolconfigEngine(t, st, v)
	spec := []ToolSpec{{Tool: "wpscan", Identity: "wpscan", Tier: TierB,
		Full: "vuln data (vp,vt)", Degraded: "p,t only"}}
	// Store beats env beats tool-config.
	rep, err := eng.Check(context.Background(), "hunt", spec)
	if err != nil {
		t.Fatal(err)
	}
	row := rep.Rows[0]
	if row.Source != "store" || captured != "wpscan-fixture-token-from-store" {
		t.Errorf("want the store value validated, got source=%q captured-masked=%s", row.Source, keys.Mask(captured))
	}
	if row.Status != keys.StatusOK || row.Mode != ModeFull {
		t.Errorf("want ok/full for the store value, got %+v", row)
	}
	// Env beats tool-config once the store entry is gone.
	if _, err := st.Remove("wpscan"); err != nil {
		t.Fatal(err)
	}
	rep, err = eng.Check(context.Background(), "hunt", spec)
	if err != nil {
		t.Fatal(err)
	}
	row = rep.Rows[0]
	if row.Source != "env" || captured != "wpscan-fixture-token-from-env" {
		t.Errorf("want the env value validated, got source=%q captured-masked=%s", row.Source, keys.Mask(captured))
	}
	// Tool-config is used and reported when store and env are empty.
	t.Setenv("WPSCAN_API_TOKEN", "")
	rep, err = eng.Check(context.Background(), "hunt", spec)
	if err != nil {
		t.Fatal(err)
	}
	row = rep.Rows[0]
	if row.Source != "wpscan-config" || captured != "wpscan-fixture-token-from-config" {
		t.Errorf("want the tool-config value validated, got source=%q captured-masked=%s", row.Source, keys.Mask(captured))
	}
	if row.Status != keys.StatusOK || row.Mode != ModeFull {
		t.Errorf("want ok/full for the tool-config value, got %+v", row)
	}
}

func TestPreflightToolConfigMissing(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("WPSCAN_API_TOKEN", "")
	st := testStore(t)
	v := ValidatorFunc(func(ctx context.Context, id string, e keys.Entry) keys.Result {
		t.Error("validator must not run when no leg holds a value")
		return keys.Result{Status: keys.StatusOK}
	})
	eng := toolconfigEngine(t, st, v)
	rep, err := eng.Check(context.Background(), "hunt",
		[]ToolSpec{{Tool: "wpscan", Identity: "wpscan", Tier: TierB,
			Full: "vuln data (vp,vt)", Degraded: "p,t only"}})
	if err != nil {
		t.Fatal(err)
	}
	row := rep.Rows[0]
	if row.Source != "missing" || row.Status != keys.StatusMissing || row.Mode != ModeDegraded {
		t.Errorf("want missing/degraded with no leg holding a value, got %+v", row)
	}
}
