package share_link

// NEXT128 probe: validate reconfirm must be angle-targeted.
// NEXT122 lab: 4 share candidates (extra-scope, edit-surface,
// expired, revoked -- none of them token-replay) cost 66,240
// of 67,679 validate requests because ReconfirmWithOpts ran
// the WHOLE hunter (6 links x 12 resources x 230 token
// presentations) per candidate. The targeted reconfirm must
// return the SAME verdict with a bounded request count, and
// a per-validate cache must not re-probe the same
// angle+share+url twice. Hunt Run coverage is untouched.

import (
	"strings"
	"testing"
	"time"

	"shikari/core"
	"shikari/twin"
)

func TestNext128ShareReconfirmAngleTargeted(t *testing.T) {
	srv := twin.New(0)
	addr, stop, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	c, scope := testClient()
	inv := twinInventory("http://" + addr)
	cands, rep := Run(c, inv, scope, twinSessions(), Options{})
	if rep.Candidates == 0 {
		t.Fatalf("twin hunt produced no share candidates, probe cannot run")
	}
	byAngle := map[string]core.Candidate{}
	for _, cd := range cands {
		angle := proofToken(cd.Proof, "angle=")
		if _, ok := byAngle[angle]; !ok {
			byAngle[angle] = cd
		}
	}
	for _, angle := range []string{"extra-scope-fields", "read-link-edit-surface",
		"expired-link-live", "revoked-link-live",
		"token-replay-list", "token-replay-cross-object"} {
		cd, ok := byAngle[angle]
		if !ok {
			t.Fatalf("angle %s missing from twin candidates %v", angle, byAngle)
		}
		reqs := 0
		c.ExchangeSink = func(ex core.Exchange) { reqs++ }
		start := time.Now()
		okv, reason := ReconfirmWithOpts(c, inv, scope, cd, twinSessions(), Options{})
		elapsed := time.Since(start)
		c.ExchangeSink = nil
		t.Logf("NEXT128 reconfirm angle=%s verdict=%v requests=%d elapsed=%s reason=%s",
			angle, okv, reqs, elapsed, reason)
		if !okv {
			t.Errorf("angle %s: targeted reconfirm verdict flipped to false (%s); hunt candidate was control:pass", angle, reason)
		}
		if !strings.Contains(reason, "control:") {
			t.Errorf("angle %s: reason lost the control: marker the registry gate needs: %s", angle, reason)
		}
		if reqs > 80 {
			t.Errorf("angle %s: reconfirm sent %d requests, want angle-targeted (<=80); full-Run reconfirm is the NEXT122 66k-request bug", angle, reqs)
		}
	}
	// A candidate whose angle no longer reproduces (clean link
	// dressed as extra-scope) must still reject, targeted.
	clean := byAngle["extra-scope-fields"]
	// Point the proof at the clean link hash by reconfirming a
	// fabricated candidate for a hash that is not in inventory:
	// signal gone, named, bounded.
	ghost := clean
	ghost.Proof = "angle=extra-scope-fields share=sha256:deadbeef matrix[guest=200] signals[x] control:pass (x)"
	reqs := 0
	c.ExchangeSink = func(ex core.Exchange) { reqs++ }
	okv, reason := ReconfirmWithOpts(c, inv, scope, ghost, twinSessions(), Options{})
	c.ExchangeSink = nil
	if okv {
		t.Errorf("ghost share hash reconfirmed true, want false: %s", reason)
	}
	if reqs > 80 {
		t.Errorf("ghost reconfirm sent %d requests, want bounded", reqs)
	}
}
