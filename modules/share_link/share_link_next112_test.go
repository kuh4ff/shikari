package share_link

// NEXT112 suite-time pin (seeded lab only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED):
// share_link package 30m timeout ka root-cause lab
// fixture pacing tha -- testClient 100/s par tha jabki
// core loopback sanity cap 1000/s hai, aur har wave ke
// saath presentations/variants badhne se har test
// sainkadon gate-paced request bhejta hai. Fixture ab
// loopback cap par hai; bahari host ka hard cap 5/s
// waisa hi pin hai taaki lab tezai kabhi asal target
// par na lage. Koi test delete/skip nahi, assertion
// kam nahi.

import (
	"testing"

	"shikari/core"
)

func TestNext112LabFixtureLoopbackRatePin(t *testing.T) {
	_, scope := testClient()
	if scope.RateLimitPerSec != core.MaxLoopbackRatePerSec {
		t.Fatalf("lab fixture rate=%d want loopback cap %d (100/s par package 30m timeout me phansta hai)",
			scope.RateLimitPerSec, core.MaxLoopbackRatePerSec)
	}
	if !core.IsLoopbackHost(scope.Target) {
		t.Fatalf("lab fixture target %q loopback nahi -- tez rate sirf apni machine ke liye hai", scope.Target)
	}
	if core.MaxExternalRatePerSec != 5 {
		t.Fatalf("external hard cap=%d want 5 (lab fix asal target pacing kabhi nahi badhata)",
			core.MaxExternalRatePerSec)
	}
	if got := core.MaxRatePerSecForHost("example.com"); got != 5 {
		t.Fatalf("external host cap=%d want 5", got)
	}
}
