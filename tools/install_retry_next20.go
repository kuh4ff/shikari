package tools

// Install retry classification (NEXT20 install Yes-All, 26 Dec 2026).
//
// Live fresh-HOME journey evidence: one transient failure left a
// tool missing for the whole hunt even though a retry seconds
// later succeeds (network reset / 5xx / timeout), while a
// disk-quota failure triggered the go-install fallback — a build
// needing MORE disk than the download that just failed for lack
// of it. Both are the same root cause: install failures were
// never classified, so nothing retried what is retryable and
// everything fell through to the most expensive route.
//
// Classification is deliberately narrow:
//   - transient: network-shaped failures + HTTP 429/5xx. Retried
//     (download layer: resume from .part; consent loop: one
//     second pass after the rest).
//   - disk-full: quota / ENOSPC. Never retried in-process and
//     never escalated to a heavier fallback; named, .part kept,
//     retry after freeing space resumes.
//   - everything else (checksum mismatch, verify failure,
//     unknown method, catalog errors): deterministic — retrying
//     the identical bytes/argv cannot change the outcome.

import (
	"strings"
	"time"
)

// installRetryBackoff is the pause before download retry
// attempts 2 and 3. A var so tests do not sleep.
var installRetryBackoff = []time.Duration{2 * time.Second, 5 * time.Second}

// downloadMaxAttempts bounds one asset download: the first try
// plus len(installRetryBackoff) transient retries.
const downloadMaxAttempts = 3

var transientInstallNeedles = []string{
	"connection reset",
	"connection refused",
	"connection aborted",
	"broken pipe",
	"i/o timeout",
	"tls handshake timeout",
	"server closed",
	"unexpected eof",
	"temporary failure in name resolution",
	"no such host", // DNS blip class; a truly wrong host fails all attempts and stays named
	"network is unreachable",
	"http 429",
	"http 500",
	"http 502",
	"http 503",
	"http 504",
	"context deadline exceeded",
	"client.timeout exceeded",
	"timeout awaiting response headers",
}

// IsTransientInstallError reports whether an install failure is
// network-shaped and worth one bounded retry. Disk-full is
// explicitly NOT transient.
func IsTransientInstallError(err error) bool {
	if err == nil || IsDiskFullError(err) {
		return false
	}
	s := strings.ToLower(err.Error())
	for _, n := range transientInstallNeedles {
		if strings.Contains(s, n) {
			return true
		}
	}
	// Bare EOF mid-body, or a short body the resume layer
	// already named incomplete: both resume from .part.
	return strings.HasSuffix(s, ": eof") ||
		(strings.Contains(s, "download") && strings.Contains(s, "incomplete:"))
}

// IsDiskFullError reports quota / ENOSPC-shaped failures: the
// destination cannot accept more bytes, so retrying or falling
// back to a source build only makes it worse.
func IsDiskFullError(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	// NEXT22: CheckDisk floor refusal is the same class --
	// destination cannot accept installs; without this the
	// whole-catalog loop ground tool-by-tool on a <500 MB
	// filesystem instead of named-aborting after 3.
	return strings.Contains(s, "disk quota exceeded") ||
		strings.Contains(s, "no space left on device") ||
		strings.Contains(s, "not enough space") ||
		(strings.Contains(s, "refusing install: only") &&
			strings.Contains(s, "free in the bundled dir"))
}
