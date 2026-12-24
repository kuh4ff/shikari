// Resilience Phase C C1 tests (DESIGN.md §6 C1): the
// rotation_by_class config block (§1.5).
package proxy

import (
	"os"
	"path/filepath"
	"testing"
)

// TestProxyRotationByClassConfig: a valid rotation_by_class
// block parses (api-only rotate_every 10 + multiplier 2,
// content-blog rotate_every 50); a class without a multiplier
// keeps the zero (unset = global) value.
func TestProxyRotationByClassConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "proxies.yaml")
	body := "enabled: true\nrotate_every: 20\ncooldown_sec: 600\n" +
		"proxies:\n  - \"http://proxy1.example.com:8080\"\n" +
		"rotation_by_class:\n" +
		"  api-only:\n    rotate_every: 10\n    cooldown_multiplier: 2\n" +
		"  content-blog:\n    rotate_every: 50\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load with a valid rotation_by_class block: %v", err)
	}
	ov, ok := cfg.RotationByClass["api-only"]
	if !ok {
		t.Fatal("rotation_by_class has no api-only entry")
	}
	if ov.RotateEvery != 10 || ov.CooldownMultiplier != 2 {
		t.Fatalf("api-only override = %+v, want rotate_every 10 + multiplier 2", ov)
	}
	ov, ok = cfg.RotationByClass["content-blog"]
	if !ok {
		t.Fatal("rotation_by_class has no content-blog entry")
	}
	if ov.RotateEvery != 50 || ov.CooldownMultiplier != 0 {
		t.Fatalf("content-blog override = %+v, want rotate_every 50 + multiplier unset (0)", ov)
	}
	if cfg.RotateEvery != 20 || cfg.CooldownSec != 600 {
		t.Fatalf("global values changed by the block: rotate_every %d, cooldown_sec %d", cfg.RotateEvery, cfg.CooldownSec)
	}
}

// TestProxyRotationByClassValidation: anything outside §1.5's
// rules is a load error, like the existing unknown-key rule —
// an unknown class, an unknown override key, a multiplier
// outside 1..4, a negative rotate_every, or a value on the
// rotation_by_class line itself.
func TestProxyRotationByClassValidation(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		"unknown class":          "rotation_by_class:\n  not-a-class:\n    rotate_every: 10\n",
		"unknown override key":   "rotation_by_class:\n  api-only:\n    frobnicate: 3\n",
		"multiplier 0":           "rotation_by_class:\n  api-only:\n    cooldown_multiplier: 0\n",
		"multiplier 5":           "rotation_by_class:\n  api-only:\n    cooldown_multiplier: 5\n",
		"negative rotate_every":  "rotation_by_class:\n  api-only:\n    rotate_every: -1\n",
		"value on block line":    "rotation_by_class: 3\n",
		"override with no class": "rotation_by_class:\n  rotate_every: 10\n",
	}
	for name, block := range cases {
		path := filepath.Join(dir, name+".yaml")
		body := "proxies:\n  - \"http://proxy1.example.com:8080\"\n" + block
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Fatalf("%s: Load must fail, got no error", name)
		}
	}
}

// TestProxyRotationByClassAbsentLoadsUnchanged: old configs
// without the block load exactly as before (empty, non-nil
// map — no override anywhere).
func TestProxyRotationByClassAbsentLoadsUnchanged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "proxies.yaml")
	body := "enabled: true\nrotate_every: 20\ncooldown_sec: 600\n" +
		"proxies:\n  - \"http://proxy1.example.com:8080\"\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load without rotation_by_class: %v", err)
	}
	if cfg.RotationByClass == nil || len(cfg.RotationByClass) != 0 {
		t.Fatalf("RotationByClass = %v, want an empty map", cfg.RotationByClass)
	}
	d := Defaults()
	if d.RotationByClass == nil || len(d.RotationByClass) != 0 {
		t.Fatalf("Defaults().RotationByClass = %v, want an empty map", d.RotationByClass)
	}
	// A programmatic override outside the rules fails
	// Validate too (not just the parser).
	d.RotationByClass["api-only"] = ClassRotation{CooldownMultiplier: 9}
	if err := d.Validate(); err == nil {
		t.Fatal("Validate must reject a cooldown_multiplier of 9")
	}
	d.RotationByClass["api-only"] = ClassRotation{RotateEvery: -2}
	if err := d.Validate(); err == nil {
		t.Fatal("Validate must reject a negative rotate_every")
	}
	d.RotationByClass = map[string]ClassRotation{"bogus": {}}
	if err := d.Validate(); err == nil {
		t.Fatal("Validate must reject an unknown class")
	}
}
