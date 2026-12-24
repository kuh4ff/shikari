package external

import (
	"os"
	"testing"

	"shikari/core"
)

// Lane E live consumer proof (env-gated, never in suite):
// SHIKARI_LANEE_LIVE=1 SHIKARI_HOME=<home> go test ./modules/external/ -run TestLaneELiveConsumers -v
// Minimal quota: shodan host lookup (no query credits), one
// chaos dataset lookup, one github code-search enumeration,
// all against example.com. Prints status notes/counts only --
// never a key value.
func TestLaneELiveConsumers(t *testing.T) {
	if os.Getenv("SHIKARI_LANEE_LIVE") != "1" {
		t.Skip("live consumer test env-gated")
	}
	out := t.TempDir()
	scope := &core.Scope{Target: "example.com"}
	st := RunShodan(scope, out, nil)
	t.Logf("shodan found=%v ran=%v note=%s", st.Found, st.Ran, st.Note)
	names, cst := RunChaos(scope, out, nil)
	t.Logf("chaos names=%d found=%v ran=%v note=%s", len(names), cst.Found, cst.Ran, cst.Note)
	gnames, gst := RunGitHubSubdomains(scope, out, nil)
	t.Logf("github-subdomains names=%d found=%v ran=%v note=%s", len(gnames), gst.Found, gst.Ran, gst.Note)
}
