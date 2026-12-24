package apikeyleaks

// classify.go — privileged-secret classification for BC01
// (fixwave Lane C B3, 2026-12-18).
//
// A pattern hit alone is not a privileged secret: publishable
// keys (pk_live/pk_test), test keys (sk_test/rk_test), Google
// browser API keys (AIza...), analytics IDs and example values
// are routinely public. classifySecret decides, from key type
// (pattern + prefix), Shannon entropy and the surrounding
// context window, whether a hit is:
//
//   - "privileged": a live secret credential type by
//     construction (Stripe live secret, GitHub PAT, Slack
//     token, private-key block, ...), or a generic assignment
//     with secret/private context and high entropy;
//   - "public-test": publishable/test/browser/analytics/
//     example material -- must never confirm;
//   - "unknown": cannot classify (redacted marker, generic
//     apiKey assignment without secret context) -- stays
//     needs-review, never confirmed.
//
// The raw value is used transiently for classification only;
// it is never stored, printed or returned. Only the class and
// a value-free reason leave this file.

import (
	"math"
	"strings"
)

// shannonEntropy returns bits-per-char entropy of v.
func shannonEntropy(v string) float64 {
	if v == "" {
		return 0
	}
	counts := map[rune]int{}
	for _, r := range v {
		counts[r]++
	}
	n := float64(len([]rune(v)))
	var h float64
	for _, c := range counts {
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// classifySecret classifies one pattern hit. context is the
// text window around the match (may be empty for controls).
func classifySecret(pattern, value, context string) (string, string) {
	lv := strings.ToLower(value)
	lc := strings.ToLower(context)
	if isExampleValue(value) {
		return "public-test", "example/placeholder value"
	}
	// Publishable / test / analytics shapes are public by
	// design, whatever pattern surfaced them.
	switch {
	case strings.HasPrefix(lv, "pk_live_"), strings.HasPrefix(lv, "pk_test_"):
		return "public-test", "publishable key (pk_)"
	case strings.HasPrefix(lv, "sk_test_"), strings.HasPrefix(lv, "rk_test_"):
		return "public-test", "test-mode secret key (sk_test/rk_test)"
	case strings.HasPrefix(value, "AIza"):
		return "public-test", "Google browser API key (AIza) - public unless unrestricted, manual restriction check"
	case strings.HasPrefix(lv, "ua-"), strings.HasPrefix(lv, "g-") && len(value) <= 16:
		return "public-test", "analytics ID"
	}
	if strings.Contains(lc, "publishable") || strings.Contains(lc, "analytics") ||
		strings.Contains(lc, "firebase") || strings.Contains(lc, "public key") ||
		strings.Contains(lc, "public_key") || strings.Contains(lc, "publickey") {
		return "public-test", "public/analytics context around the value"
	}
	// next20261222: per-pattern minimum length. A truncated
	// prefix fragment is unknown, never privileged.
	minLen := map[string]int{
		"github-pat": 24, "github-fine-grained-pat": 30,
		"slack-token": 20, "slack-app-token": 20,
		"sendgrid-key": 40, "npm-token": 24,
		"stripe-secret": 24, "aws-access-key": 20,
	}
	if m, ok := minLen[pattern]; ok && len(value) < m {
		return "unknown", pattern + " fragment below minimum key length - not a full credential"
	}
	switch pattern {
	case "private-key-block":
		return "privileged", "private key block header"
	case "stripe-secret":
		if strings.HasPrefix(lv, "sk_live_") || strings.HasPrefix(lv, "rk_live_") {
			return "privileged", "Stripe live secret/restricted key"
		}
		return "unknown", "Stripe-shaped key without live/test prefix resolved"
	case "aws-access-key":
		return "privileged", "AWS access key ID (credential identifier; example value excluded)"
	case "github-pat", "github-fine-grained-pat":
		return "privileged", "GitHub personal access token"
	case "slack-token", "slack-app-token":
		return "privileged", "Slack token"
	case "sendgrid-key":
		return "privileged", "SendGrid API key"
	case "npm-token":
		return "privileged", "npm access token"
	case "openai-sk":
		// next20261222 length/context gate: a real OpenAI
		// secret is sk- + 48 (legacy) or sk-proj-/svcacct-/
		// admin- + long body. The 0.147 muse.ai confirm was
		// len 19-20 - short sk- fragments in JS identifiers
		// are not keys. Short or low-entropy stays unknown
		// (needs-review), never confirmed.
		if len(value) < 35 {
			return "unknown", "sk- fragment too short for a real OpenAI secret (len<35) - identifier/fragment, not a key"
		}
		if shannonEntropy(value) < 3.5 {
			return "unknown", "sk- shape with low entropy - fixture-like"
		}
		return "privileged", "sk- secret key shape, full length, high entropy"
	case "google-api-key":
		return "public-test", "Google browser API key - public unless unrestricted, manual restriction check"
	case "generic-key-assignment":
		secretCtx := strings.Contains(lc, "secret") || strings.Contains(lc, "private") ||
			strings.Contains(lc, "password") || strings.Contains(lc, "passwd")
		if secretCtx && len(value) >= 32 && shannonEntropy(value) >= 3.8 {
			return "privileged", "generic assignment with secret/private context and high entropy"
		}
		return "unknown", "generic key assignment without secret context or sufficient entropy (public apiKey is common)"
	case "redacted-key-assignment":
		return "unknown", "client-redacted assignment - value unavailable to classify"
	}
	return "unknown", "unclassified pattern " + pattern
}

// secretControlOK measures the benign control for BC01: control
// values that must classify public-test/unknown, never
// privileged -- a publishable key, a test key, a Google
// browser key, an analytics ID, the AWS example key, and a
// firebase-context generic apiKey. Synthetic values only; no
// real credential is involved.
func secretControlOK() bool {
	controls := []struct{ pattern, value, context string }{
		{"stripe-secret", "pk_live_ControlControlControl1", "stripe publishable"},
		{"stripe-secret", "sk_test_" + "ControlControlControl1", "stripe test"},
		{"google-api-key", "AIza" + strings.Repeat("C", 35), "google maps browser key"},
		{"generic-key-assignment", "UA-12345678-1", "analytics id"},
		{"aws-access-key", "AKIAIOSFODNN7EXAMPLE", "aws example"},
		{"generic-key-assignment", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789", "firebase apiKey config"},
		{"redacted-key-assignment", "[KEY-REDACTED]", "apiKey assignment"},
		{"openai-sk", "sk-AbCdEfGhIjKlMnOp", "const k ="},
		{"openai-sk", "sk-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0", "task identifier"},
	}
	for _, ctl := range controls {
		if class, _ := classifySecret(ctl.pattern, ctl.value, ctl.context); class == "privileged" {
			return false
		}
	}
	return true
}
