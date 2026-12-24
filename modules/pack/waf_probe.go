// WAF-aware probe helper (Resilience Phase B).
//
// wafProbe is the shared retry loop the SQLi + XSS deep
// runners use: send a value, and when the response is
// WAF-blocked, automatically retry with the next bypass
// variant (within the Session's hard bounds) instead of
// giving up. It is the ONLY place a bypass retry happens —
// the runners never retry a blocked probe on their own.
//
// The runner provides `send`: it sends the value with the
// variant applied (a zero Variant means "plain", the first
// send) and returns the response plus whether a request was
// actually sent (false when the runner's probe budget is
// exhausted — a budget-exhausted send is NOT a bypass, and
// wafProbe stops at once without consuming a bypass attempt).
//
// Returns the final response and the variant that produced
// it (a zero Variant when the first send worked, or when no
// bypass was possible). A bypassed 200 is NOT a finding —
// the runner still runs its normal detection on the
// response, and the candidate still goes through the normal
// reconfirmation (the proof records the variant so the
// reconfirm replays it).
package pack

import (
	"path/filepath"

	"shikari/core"
	"shikari/core/events"
	"shikari/core/waf"
)

// wafProbe sends value (via send) and retries with bypass
// variants while the response is WAF-blocked. sess may be nil
// (no bypass — a plain send, the pre-Phase-B behaviour for
// library callers that never configured a session).
// deepClient binds a deep runner's HTTP client to the
// watchdog step context (opts.Ctx, lane C sqli-deep orphan
// fix): on timeout/stall the in-flight request and the
// rate-gate wait cancel instead of running on as an orphan.
// Nil Ctx (library callers/tests) returns c unchanged.
func deepClient(c *core.Client, opts core.RunOptions) *core.Client {
	if opts.Ctx == nil || c == nil {
		return c
	}
	return c.WithContext(opts.Ctx)
}

func wafProbe(sess *waf.Session, pointKey, kind string, send func(v waf.Variant) (*core.Result, bool)) (*core.Result, waf.Variant) {
	res, sent := send(waf.Variant{})
	if !sent {
		return nil, waf.Variant{}
	}
	if sess == nil {
		return res, waf.Variant{}
	}
	sig := sess.Signal(res)
	if sig == waf.SignalNotBlocked || sig == waf.SignalChallenge {
		return res, waf.Variant{}
	}
	for {
		v, backoff, ok := sess.Next(sig, pointKey, kind)
		if !ok {
			return res, waf.Variant{}
		}
		sess.Sleep(backoff)
		res2, sent2 := send(v)
		if !sent2 {
			return res, waf.Variant{}
		}
		sig2 := sess.Signal(res2)
		outcome := "blocked"
		if sig2 == waf.SignalNotBlocked {
			outcome = "worked"
		} else if sig2 == waf.SignalChallenge {
			outcome = "challenge"
		}
		events.Emit(events.WAFBypass(sess.Tool(), pointKey, v.ID, string(sig2), outcome, statusOf(res2)))
		sess.Report(pointKey, v, sig2, statusOf(res2))
		if sig2 == waf.SignalNotBlocked {
			return res2, v
		}
		res, sig = res2, sig2
		if sig == waf.SignalChallenge {
			return res, waf.Variant{}
		}
	}
}

// statusOf returns the HTTP status (0 when the send failed).
func statusOf(r *core.Result) int {
	if r == nil {
		return 0
	}
	return r.Status
}

// wafRunID derives a run ID from the audit dir (the run's
// session dir): its base name, e.g.
// "20261129-153033-www.hostinger.com". Empty when the audit
// dir is empty (library callers) — the Session seed still
// works, it is just less unique.
func wafRunID(auditDir string) string {
	if auditDir == "" {
		return ""
	}
	return filepath.Base(auditDir)
}
