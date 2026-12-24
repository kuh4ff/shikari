// Batch 8 re-confirmation (wire-all Phase 2): the validate-side
// half of the service-enum runners in svc_enum.go.
//
// Contract (same as ReconfirmOpenSSLExpiry in recon_extra.go):
// each function re-runs the SAME tool against the SAME target
// named in the candidate's proof and requires the SAME signal,
// compared by sha256 — a changed share list, community, sysDescr,
// user, STARTTLS offer or protocol set REJECTS, it never
// confirms on the hunt-time reading. A missing binary, a
// timeout, or an unparseable proof is a reject with the reason,
// never a silent pass. No reconfirm function writes a summary,
// creates a candidate, or touches the run dir (temp input files
// live in os.TempDir and are removed after the run).
//
// Scope: every host-bearing reconfirm takes the run scope `s`
// (in scope in cmdValidate) and HostAllowed-checks the host
// before the tool runs. ReconfirmResponder takes no scope —
// its target is a local interface, not a host — but it
// re-validates the interface string and removes any
// Responder-Session.log dropped in the working directory,
// mirroring RunResponder's cleanup.
//
// ReconfirmSwaks takes the relay recipient explicitly: relay
// candidates store only the recipient's sha256, so validate
// must be given the same --swaks-to address as the hunt.
// commix/sqlmap/sqlmap/weevely need no reconfirm function:
// they annotate existing candidates in place, so there is no
// Batch 8 candidate of theirs for validate to re-check.
package external

import (
	"fmt"
	"strings"

	"shikari/core"
)

// b8ProofToken extracts a `key=value` token from the token block
// of a candidate proof (the part before " | "). Values are
// single tokens (host/share/user/community/verdict/iface/
// requester); an absent key returns "".
func b8ProofToken(proof, key string) string {
	head := proof
	if i := strings.Index(proof, " | "); i >= 0 {
		head = proof[:i]
	}
	for _, f := range strings.Fields(head) {
		if v, ok := strings.CutPrefix(f, key+"="); ok {
			return v
		}
	}
	return ""
}

// b8ProofSignalHash extracts the hex after "signal-sha256:" in a
// candidate proof; "" when the proof carries no signal hash.
func b8ProofSignalHash(proof string) string {
	const marker = "signal-sha256:"
	i := strings.Index(proof, marker)
	if i < 0 {
		return ""
	}
	rest := proof[i+len(marker):]
	if j := strings.IndexAny(rest, " \t\n"); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

// b8ProofColonToken extracts a `key:value` token from a proof
// (the colon form the swaks relay proof uses for
// relay-to-sha256:, mirroring signal-sha256:); "" when absent.
func b8ProofColonToken(proof, key string) string {
	marker := key + ":"
	i := strings.Index(proof, marker)
	if i < 0 {
		return ""
	}
	rest := proof[i+len(marker):]
	if j := strings.IndexAny(rest, " \t\n"); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

// b8ReconfirmScope is the shared scope pre-check: a nil scope or
// a host outside it rejects before any tool runs.
func b8ReconfirmScope(s *core.Scope, host string) (bool, string) {
	if s == nil {
		return false, "no scope loaded — cannot re-confirm"
	}
	if strings.TrimSpace(host) == "" {
		return false, "candidate proof has no host — cannot re-confirm"
	}
	if !s.HostAllowed(host) {
		return false, fmt.Sprintf("host %s is out of scope — refusing to re-probe", host)
	}
	return true, ""
}

// ReconfirmSwaks re-runs the swaks probe named in the candidate's
// proof. verdict=no-starttls re-runs the EHLO probe and requires
// STARTTLS to still be absent (signal "starttls=absent
// host=<h>"). verdict=relay re-runs the relay probe — MAIL FROM
// a probe sender, RCPT TO relayTo, quit before DATA, so no mail
// is ever delivered — and requires RCPT to still return 250
// (signal "relay=accepted host=<h> to-sha256=<sha256(relayTo)>").
// relayTo must be the same mailbox as the hunt: the candidate
// stores only its sha256, and a different address rejects
// outright; an empty relayTo rejects with the flag to pass.
func ReconfirmSwaks(s *core.Scope, cd core.Candidate, relayTo string) (bool, string) {
	host := b8ProofToken(cd.Proof, "host")
	port := b8ProofToken(cd.Proof, "port")
	verdict := b8ProofToken(cd.Proof, "verdict")
	want := b8ProofSignalHash(cd.Proof)
	if host == "" || port == "" || verdict == "" || want == "" {
		return false, "swaks: candidate proof is missing host/port/verdict/signal — cannot re-confirm"
	}
	if ok, reason := b8ReconfirmScope(s, host); !ok {
		return false, "swaks: " + reason
	}
	lt, skip := resolveLinuxTool("swaks")
	if skip != "" {
		return false, fmt.Sprintf("swaks: %s — cannot re-confirm on %s", skip, host)
	}
	switch verdict {
	case "no-starttls":
		out, _, timedOut, runErr := runResolvedTool(lt, swaksTimeout, -1,
			"--server", host, "--port", port,
			"--to", "probe@example.invalid", "--from", "probe@example.invalid",
			"--quit-after", "EHLO")
		if timedOut {
			return false, fmt.Sprintf("swaks: EHLO probe timed out after %s on %s — cannot re-confirm", swaksTimeout, host)
		}
		if runErr != nil && len(string(out)) == 0 {
			return false, fmt.Sprintf("swaks: EHLO probe failed on %s: %v", host, runErr)
		}
		tr := parseSwaksTranscript(string(out))
		if !tr.ehloOK {
			return false, fmt.Sprintf("swaks: no EHLO 250 reply from %s:%s — cannot re-confirm (dead connection is not no-STARTTLS)", host, port)
		}
		if tr.startTLSOffered {
			return false, fmt.Sprintf("swaks: %s:%s now offers STARTTLS — the no-STARTTLS finding is gone", host, port)
		}
		if b8ProofHash("starttls=absent host="+host) != want {
			return false, "swaks: signal hash mismatch — stale proof, rejecting"
		}
		return true, fmt.Sprintf("re-check: swaks EHLO probe still finds no STARTTLS on %s:%s", host, port)
	case "relay":
		if relayTo == "" {
			return false, "swaks: relay re-confirmation needs --swaks-to <your mailbox> (the same address as the hunt — the candidate stores only its sha256)"
		}
		if b8ProofHash(relayTo) != b8ProofColonToken(cd.Proof, "relay-to-sha256") {
			return false, "swaks: --swaks-to does not match the hunt's recipient (sha256 differs) — pass the same address as the hunt"
		}
		if !strings.Contains(relayTo, "@") || !strings.Contains(strings.SplitN(relayTo, "@", 2)[1], ".") {
			return false, "swaks: --swaks-to is not a plausible mailbox — cannot re-confirm the relay"
		}
		out, _, timedOut, runErr := runResolvedTool(lt, swaksTimeout, -1,
			"--server", host, "--port", port,
			"--to", relayTo, "--from", "shikari-probe@example.invalid",
			"--quit-after", "RCPT")
		if timedOut {
			return false, fmt.Sprintf("swaks: relay probe timed out after %s on %s — cannot re-confirm", swaksTimeout, host)
		}
		if runErr != nil && len(string(out)) == 0 {
			return false, fmt.Sprintf("swaks: relay probe failed on %s: %v", host, runErr)
		}
		rtr := parseSwaksTranscript(string(out))
		if !rtr.rcptAccepted {
			return false, fmt.Sprintf("swaks: RCPT TO no longer returns 250 on %s:%s (got %s) — the relay is closed", host, port, firstNonEmpty(rtr.rcptCode, "no reply"))
		}
		signal := "relay=accepted host=" + host + " to-sha256=" + b8ProofHash(relayTo)
		if b8ProofHash(signal) != want {
			return false, "swaks: relay signal hash mismatch — stale proof, rejecting"
		}
		return true, fmt.Sprintf("swaks: relay probe still gets 250 to RCPT TO on %s:%s (quit before DATA — no mail delivered)", host, port)
	default:
		return false, fmt.Sprintf("swaks: unknown verdict %q in candidate proof — cannot re-confirm", verdict)
	}
}
