// Resilience Phase C C4a tests (DESIGN.md §6 C4): the Session
// never offers a method variant on a login point (§4.2 — the
// "login:" point-key prefix filters the method family even
// though the kind is "post-form").
package waf

import (
	"testing"
	"time"
)

// TestLoginPointVariantsExcludeMethod: with a raised per-point
// bound (4, so a 4-variant catalog is fully offered), a
// non-login post-form point is offered all 4 variants
// (double-encode, comment-spaces, browser-ua, get-method),
// while a login point is offered exactly 3 (the same minus
// get-method). The 3 match the per-point bound exactly.
func TestLoginPointVariantsExcludeMethod(t *testing.T) {
	sleep := func(time.Duration) {}
	newSess := func() *Session {
		return NewSession(SessionConfig{
			Tool: "sqli-deep", Target: "example.test",
			MaxPerPoint: 4, Sleep: sleep,
		})
	}
	drain := func(s *Session, pointKey string) []string {
		var ids []string
		for {
			v, _, ok := s.Next(SignalWAFBlock, pointKey, "post-form")
			if !ok {
				break
			}
			ids = append(ids, v.ID)
			s.Report(pointKey, v, SignalWAFBlock, 403)
		}
		return ids
	}
	plain := drain(newSess(), "https://example.test/login?username")
	if got := joinIDs(plain); got != "double-encode,comment-spaces,browser-ua,get-method" {
		t.Errorf("non-login post-form variants = %q, want all 4 incl. get-method", got)
	}
	login := drain(newSess(), "login:https://example.test/login:username")
	if got := joinIDs(login); got != "double-encode,comment-spaces,browser-ua" {
		t.Errorf("login-point variants = %q, want exactly 2 encoding + 1 header, no method variant", got)
	}
}
