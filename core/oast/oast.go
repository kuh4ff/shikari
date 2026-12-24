// Package oast is the out-of-band callback plumbing for the SSRF
// hunter (plan/84 Batch B): a collaborator URL, a per-probe token,
// and the callback check. The collaborator is the researcher's own
// service (Burp Collaborator, webhook.site, or the twin itself in
// a lab run) — never the target, never an internal host.
package oast

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// EnvVar is the env var that overrides scope.yaml `oast_url`.
const EnvVar = "SHIKARI_OAST_URL"

// Token returns a fresh per-probe token: "shikari-" + 16 hex chars.
// A token is unique per probe so a callback is attributable to
// exactly one probe — a stale token can never confirm a later run.
func Token() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand never fails on a supported platform; fall
		// back to a time-based token rather than an empty one.
		return fmt.Sprintf("shikari-%d", time.Now().UnixNano())
	}
	return "shikari-" + hex.EncodeToString(b)
}

// MarkerURL joins a collaborator base URL and a token: the URL the
// target is asked to fetch. The token lives under /oast/: that is
// the twin's record endpoint, and for a real collaborator
// (webhook.site, Burp Collaborator) any unique path under the base
// is recorded the same way — the /oast/ prefix keeps the marker
// namespace separate from the collaborator's own pages.
func MarkerURL(oastURL, token string) string {
	return strings.TrimRight(oastURL, "/") + "/oast/" + token
}

// CheckURL is the URL that reports whether a token was seen:
// the collaborator's /oast-check/<token> endpoint (twin-style).
// A collaborator without that endpoint returns an error here,
// and the caller treats the callback as unchecked, never as hit.
func CheckURL(oastURL, token string) string {
	return strings.TrimRight(oastURL, "/") + "/oast-check/" + token
}

// Check asks the collaborator whether the token was seen. It uses
// a plain HTTP client, NOT the scoped SHIKARI client: the
// collaborator is the researcher's own service, not a target, so
// the scope guard must not refuse the check. The URL is built
// only from a validated collaborator base (see Valid) and a hex
// token, so no caller input reaches the request line.
func Check(oastURL, token string) (bool, error) {
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(CheckURL(oastURL, token))
	if err != nil {
		return false, fmt.Errorf("oast check: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return false, fmt.Errorf("oast check: collaborator answered %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return false, fmt.Errorf("oast check: %w", err)
	}
	var out struct {
		Hit bool `json:"hit"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return false, fmt.Errorf("oast check: collaborator did not answer {\"hit\": bool}: %w", err)
	}
	return out.Hit, nil
}

// Valid refuses a collaborator URL that would turn the SSRF probe
// into an internal fetch: a non-http(s) scheme, a missing host, a
// cloud-metadata host, or the target host itself — except when the
// target is loopback (a lab run, where the twin IS the
// collaborator). A webhook.site / Burp Collaborator URL passes;
// http://169.254.169.254/ never does.
func Valid(raw, targetHost string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("oast_url %q is not a URL", raw)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("oast_url %q must be http(s)", raw)
	}
	host := strings.ToLower(u.Hostname())
	switch host {
	case "169.254.169.254", "metadata.google.internal", "100.100.100.200":
		return fmt.Errorf("oast_url host %q is a metadata host — never a collaborator", host)
	}
	target := strings.ToLower(strings.TrimSpace(targetHost))
	if host == target && target != "" && target != "127.0.0.1" && target != "localhost" && target != "::1" {
		return fmt.Errorf("oast_url host %q is the target itself — the collaborator must be a separate host", host)
	}
	return nil
}
