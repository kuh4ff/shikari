package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseRunOptions(t *testing.T) {
	if got := ParseRunOptions([]string{"--safe", "--aggressive"}); !got.Aggressive {
		t.Fatal("ParseRunOptions must see --aggressive")
	}
	if got := ParseRunOptions([]string{"--safe"}); got.Aggressive {
		t.Fatal("ParseRunOptions must default to non-aggressive")
	}
	if got := ParseRunOptions(nil); got.Aggressive {
		t.Fatal("ParseRunOptions(nil) must default to non-aggressive")
	}
	// "--aggressive=false" is not a spelling: the flag is
	// boolean-present only, so a config-style value must not
	// enable it.
	if got := ParseRunOptions([]string{"--aggressive=false"}); got.Aggressive {
		t.Fatal("--aggressive=false must not enable aggression")
	}
	if got := ParseRunOptions([]string{"--aggressive=true"}); got.Aggressive {
		t.Fatal("--aggressive=true must not enable aggression (present-only flag)")
	}
}

func TestParseRunOptionsIgnoresEnv(t *testing.T) {
	// There is deliberately no SHIKARI_AGGRESSIVE env var: even
	// if one is set in the environment, argv alone decides.
	t.Setenv("SHIKARI_AGGRESSIVE", "1")
	t.Setenv("SHIKARI_AGGRESSIVE", "true")
	if got := ParseRunOptions([]string{"--safe"}); got.Aggressive {
		t.Fatal("an env var must never enable aggression")
	}
}

func TestRunOptionsDepthValues(t *testing.T) {
	normal := RunOptions{}
	agg := RunOptions{Aggressive: true}
	if normal.ProbeSample() != 5 || agg.ProbeSample() != 25 {
		t.Fatalf("ProbeSample normal/aggressive = %d/%d, want 5/25", normal.ProbeSample(), agg.ProbeSample())
	}
	if normal.ProbeCap() != 600 || agg.ProbeCap() != 3000 {
		t.Fatalf("ProbeCap normal/aggressive = %d/%d, want 600/3000", normal.ProbeCap(), agg.ProbeCap())
	}
	if normal.DeepCap(200) != 200 || agg.DeepCap(200) != 1000 {
		t.Fatalf("DeepCap(200) normal/aggressive = %d/%d, want 200/1000", normal.DeepCap(200), agg.DeepCap(200))
	}
	if normal.SQLMapLevel() != 1 || agg.SQLMapLevel() != 2 {
		t.Fatalf("SQLMapLevel normal/aggressive = %d/%d, want 1/2", normal.SQLMapLevel(), agg.SQLMapLevel())
	}
	if normal.SQLMapRisk() != 1 || agg.SQLMapRisk() != 2 {
		t.Fatalf("SQLMapRisk normal/aggressive = %d/%d, want 1/2", normal.SQLMapRisk(), agg.SQLMapRisk())
	}
	if normal.MaxSQLMapConfirm() != 3 || agg.MaxSQLMapConfirm() != 6 {
		t.Fatalf("MaxSQLMapConfirm normal/aggressive = %d/%d, want 3/6", normal.MaxSQLMapConfirm(), agg.MaxSQLMapConfirm())
	}
	if normal.DeepPagesMax() != 20 || agg.DeepPagesMax() >= 0 {
		t.Fatalf("DeepPagesMax normal/aggressive = %d/%d, want 20/negative (unbounded)", normal.DeepPagesMax(), agg.DeepPagesMax())
	}
	if normal.JSChunksMax() != 256 || agg.JSChunksMax() <= 256 {
		t.Fatalf("JSChunksMax normal/aggressive = %d/%d, want 256/>256", normal.JSChunksMax(), agg.JSChunksMax())
	}
	if normal.ForceDeep() || !agg.ForceDeep() {
		t.Fatal("ForceDeep must be false normally, true aggressive")
	}
	if normal.NucleiFull() || !agg.NucleiFull() {
		t.Fatal("NucleiFull must be false normally, true aggressive")
	}
	if normal.Label() != "normal" || agg.Label() != "aggressive" {
		t.Fatalf("Label normal/aggressive = %q/%q", normal.Label(), agg.Label())
	}
}

// Aggression is depth, not speed: the effective rate is the
// scope rate, unchanged, at either setting.
func TestRunOptionsRateUnchanged(t *testing.T) {
	for _, rate := range []int{1, 3, 5} {
		if got := (RunOptions{Aggressive: true}).EffectiveRateLimit(rate); got != rate {
			t.Fatalf("aggressive EffectiveRateLimit(%d) = %d, want %d (unchanged)", rate, got, rate)
		}
	}
	if got := (RunOptions{}).EffectiveRateLimit(50); got != 5 {
		t.Fatalf("EffectiveRateLimit(50) = %d, want 5 (scope cap)", got)
	}
	if got := (RunOptions{}).EffectiveRateLimit(0); got != 1 {
		t.Fatalf("EffectiveRateLimit(0) = %d, want 1", got)
	}
}

func TestRunOptionsHeaderLine(t *testing.T) {
	h := RunOptions{Aggressive: true}.HeaderLine("hunt", "example.test")
	if !strings.Contains(h, "aggression=aggressive") || !strings.Contains(h, "hunt") || !strings.Contains(h, "example.test") {
		t.Fatalf("aggressive header line must show state, command and target: %q", h)
	}
	h = RunOptions{}.HeaderLine("discover", "example.test")
	if !strings.Contains(h, "aggression=normal") {
		t.Fatalf("normal header line must show aggression=normal: %q", h)
	}
}

func TestAggressiveInScopeFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "scope.yaml")
	if err := os.WriteFile(p, []byte("target: example.test\naggressive: true\nrate_limit: 5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ok, err := AggressiveInScopeFile(p)
	if err != nil || !ok {
		t.Fatalf("AggressiveInScopeFile must detect aggressive: true (ok=%v err=%v)", ok, err)
	}
	p2 := filepath.Join(dir, "scope2.yaml")
	if err := os.WriteFile(p2, []byte("target: example.test\nrate_limit: 5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if ok, err := AggressiveInScopeFile(p2); err != nil || ok {
		t.Fatalf("AggressiveInScopeFile must be false without the key (ok=%v err=%v)", ok, err)
	}
	p3 := filepath.Join(dir, "scope3.yaml")
	if err := os.WriteFile(p3, []byte("target: example.test\naggressive: false\nrate_limit: 5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if ok, err := AggressiveInScopeFile(p3); err != nil || ok {
		t.Fatalf("aggressive: false must not count as enabling (ok=%v err=%v)", ok, err)
	}
}

// A scope file may not enable aggressive mode (DESIGN.md §4.1):
// LoadScope refuses `aggressive: true` outright.
func TestLoadScopeRefusesAggressive(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "scope.yaml")
	if err := os.WriteFile(p, []byte("target: example.test\naggressive: true\nrate_limit: 5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadScope(p); err == nil {
		t.Fatal("LoadScope must refuse a scope file with aggressive: true")
	} else if !strings.Contains(err.Error(), "aggressive") {
		t.Fatalf("refusal must name aggression: %v", err)
	}
	// aggressive: false stays loadable.
	p2 := filepath.Join(dir, "scope2.yaml")
	if err := os.WriteFile(p2, []byte("target: example.test\naggressive: false\nrate_limit: 5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadScope(p2); err != nil {
		t.Fatalf("LoadScope must accept aggressive: false: %v", err)
	}
}

// Auto-approve parse (Lane A): exact flag only, default off,
// env ignored, "=..." spelling never enables.
func TestParseRunOptionsAutoApprove(t *testing.T) {
	if got := ParseRunOptions([]string{"--safe", "--auto-approve"}); !got.AutoApprove {
		t.Fatal("ParseRunOptions must see --auto-approve")
	}
	if got := ParseRunOptions([]string{"--safe"}); got.AutoApprove {
		t.Fatal("auto-approve must default off")
	}
	if got := ParseRunOptions([]string{"--auto-approve=true"}); got.AutoApprove {
		t.Fatal("--auto-approve=true must not enable (present-only flag)")
	}
	if got := ParseRunOptions([]string{"--aggressive", "--auto-approve"}); !got.Aggressive || !got.AutoApprove {
		t.Fatal("aggressive + auto-approve must both parse")
	}
	t.Setenv("SHIKARI_AUTO_APPROVE", "1")
	if got := ParseRunOptions([]string{"--safe"}); got.AutoApprove {
		t.Fatal("env var must never enable auto-approve")
	}
	if h := (RunOptions{AutoApprove: true}).HeaderLine("hunt", "example.test"); !strings.Contains(h, "auto-approve=on") {
		t.Fatalf("header must show auto-approve=on: %q", h)
	}
}
