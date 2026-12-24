package main

// Wave-2 Worker L: version/build stamping. `version` must be a
// var so -ldflags -X main.version=... can stamp a ship build,
// the stamp must reach core.UserAgent, and the update rebuild
// must pass the -X flags instead of building another anonymous
// "dev (unknown)" binary.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestVersionVarStampableAndSyncsUA(t *testing.T) {
	oldV, oldCore := version, core.Version
	defer func() { version, core.Version = oldV, oldCore }()
	version = "0.117.0"
	syncVersion()
	if got, want := core.UserAgent(), "SHIKARI/0.117.0 (own-site testing)"; got != want {
		t.Errorf("UserAgent after stamp = %q, want %q", got, want)
	}
}

func TestUpdateLdflagsStampsVersion(t *testing.T) {
	s := updateLdflags("0.117.0", "abc1234", "2026-12-15T00:00:00Z")
	for _, want := range []string{
		"-s -w",
		"-X main.version=0.117.0",
		"-X main.buildCommit=abc1234",
		"-X main.buildDate=2026-12-15T00:00:00Z",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("updateLdflags = %q, missing %q", s, want)
		}
	}
}
