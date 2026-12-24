package intercept

import (
	"strings"

	"shikari/core"
)

// ScopeDecision is the interception scope decision for one
// request (DESIGN.md §3.3 scope.go). Recording is fail-CLOSED,
// browsing is fail-FRIENDLY (§3.3.1): any doubt about scope
// means do not record, but the request is still forwarded so
// the user's browsing does not break. Only a blocked path is
// refused outright — that is the operator's own scope rule,
// the same refusal the hunters apply.
type ScopeDecision struct {
	Record  bool   // record this request (in-scope, allowed method, unblocked path)
	Forward bool   // forward it (untouched when !Record)
	Refuse  bool   // refuse with a proxy error instead of forwarding (blocked path)
	Reason  string // why, in plain words (host only, never a URL)
}

// DecideScope decides the interception fate of one request from
// the loaded scope, using Scope.HostAllowed / PathBlocked /
// MethodAllowed — the same predicates the hunters use, not a
// second scope implementation. A nil scope, an empty host, or
// any HostAllowed refusal means fail-closed on recording
// (Record=false) with forwarding preserved (Forward=true).
// A blocked path is the one refusal: Record=false,
// Forward=false, Refuse=true. A disallowed method is forwarded
// untouched but not recorded — the method is not one the tool
// tests, but breaking the user's browsing for it helps nobody.
func DecideScope(s *core.Scope, host, path, method string) ScopeDecision {
	host = strings.ToLower(strings.TrimSpace(host))
	if s == nil {
		return ScopeDecision{Forward: true, Reason: "scope unavailable — fail-closed on recording, forwarding preserved"}
	}
	if host == "" {
		return ScopeDecision{Forward: true, Reason: "empty host — fail-closed on recording, forwarding preserved"}
	}
	if !s.HostAllowed(host) {
		return ScopeDecision{Forward: true, Reason: "host " + host + " is out of scope — forwarded untouched, never recorded"}
	}
	if s.PathBlocked(path) {
		return ScopeDecision{Refuse: true, Reason: "path blocked by scope"}
	}
	if !s.MethodAllowed(method) {
		return ScopeDecision{Forward: true, Reason: "method " + method + " not allowed — forwarded untouched, never recorded"}
	}
	return ScopeDecision{Record: true, Forward: true, Reason: "in scope"}
}
