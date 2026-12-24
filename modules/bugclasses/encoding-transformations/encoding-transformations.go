// Package encodingx implements the SHIKARI Encoding Transformations
// hunter (BC16, CWE-176). Safe probe only: a double-encoded marker
// and a unicode-normalised marker. The candidate signal is that the
// server decoded the value further than a single URL-decode and
// reflected the decoded form — a transformation a filter that only
// decodes once would miss. The marker is inert text; nothing is
// smuggled past a filter toward a sensitive sink.
package encodingx

import (
	"net/url"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for Encoding Transformations (BC16).
type Hunter struct{}

// Meta returns the static metadata for this hunter.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC16", Slug: "encoding-transformations", Name: "Encoding Transformations",
		CWE: "CWE-176", Ceiling: "Low", Mode: "probe",
		Summary: "Double-encoded / unicode-normalised marker probe; decoded and reflected means the server transforms encodings.",
	}
}

// doubleEncoded is the marker sent double-URL-encoded on the wire:
// the decoded target is "SHIKARI-MARKER/test". A server that decodes
// twice reflects the slash form; a server that decodes once shows
// the %2F form.
const doubleEncoded = "SHIKARI-MARKER%252Ftest"

// decodedTarget is what a double-decoding server reflects.
const decodedTarget = "SHIKARI-MARKER/test"

// fullwidthProbe is the marker with its first letter in fullwidth
// form (U+FF33, sent percent-encoded). A server that unicode
// normalises (NFKC) reflects the plain ASCII marker.
const fullwidthProbe = "%EF%BC%B3HIKARI-MARKER"

// fullwidthRune is the fullwidth S itself, for the detector.
const fullwidthRune = "Ｓ"

// rawProbeURL builds a probe URL with the raw (already-encoded) value
// placed verbatim in the query string — it must NOT be encoded again,
// or the probe would be triple-encoded instead of double-encoded.
// Remaining-B: other query params are PRESERVED (the old version
// replaced the whole query, changing the endpoint's behaviour and
// manufacturing both FPs and FNs); only the probe param is set.
func rawProbeURL(u, param, rawValue string) string {
	parsed, err := url.Parse(u)
	if err != nil {
		return u
	}
	var parts []string
	for _, kv := range strings.Split(parsed.RawQuery, "&") {
		if kv == "" {
			continue
		}
		k := kv
		if i := strings.Index(kv, "="); i >= 0 {
			k = kv[:i]
		}
		if unesc, err := url.QueryUnescape(k); err == nil && unesc == param {
			continue
		}
		parts = append(parts, kv)
	}
	parts = append(parts, url.QueryEscape(param)+"="+rawValue)
	parsed.RawQuery = strings.Join(parts, "&")
	return parsed.String()
}

// detectDoubleEncoded reports true when the probe response contains
// the fully decoded marker and the baseline has no marker at all.
// Remaining-B: the still-encoded guard is MARKER-LOCAL and
// case-insensitive (the old body-wide "%2F" check suppressed a real
// hit whenever any unrelated link in the page carried %2f).
func detectDoubleEncoded(probeBody, baselineBody string) bool {
	if strings.Contains(baselineBody, spec.Marker) {
		return false
	}
	low := strings.ToLower(probeBody)
	if strings.Contains(low, "shikari-marker%2ftest") || strings.Contains(low, "shikari-marker%252ftest") {
		return false // marker itself still encoded — not decoded
	}
	return strings.Contains(probeBody, decodedTarget)
}

// detectUnicodeNormalised reports true when the probe response
// contains the plain ASCII marker, the baseline has none, and the
// fullwidth form is gone (it was normalised, not echoed raw).
func detectUnicodeNormalised(probeBody, baselineBody string) bool {
	if strings.Contains(baselineBody, spec.Marker) {
		return false
	}
	if strings.Contains(probeBody, fullwidthRune) {
		return false // echoed raw — not normalised
	}
	return strings.Contains(probeBody, spec.Marker)
}

// probeParam picks the probe param: the first listed param, else "q".
func probeParam(ep discovery.Endpoint) string {
	if len(ep.Params) > 0 {
		return ep.Params[0]
	}
	return "q"
}

// Run probes params with the double-encoded and unicode markers.
// Remaining-B: whole-inventory relevant-first points (was
// FirstEndpoints(8) starvation), BOTH transforms per point (the old
// continue after a double-encoded hit never ran the unicode arm),
// status-200 gate, same-point inert baseline, and tiered severity:
// reflection alone is an Info note; Low only with a differential
// (the plain literal form is blocked/stripped while the encoded
// form reaches reflection - a filter that decodes once).
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	var skips []string
	n := 0
	points, total := spec.OrderedPoints(inv, 8, func(ep discovery.Endpoint) (string, bool, bool) {
		// PickParam's bool is "preferred", not "ok": ok is param != "".
		param, preferred := spec.PickParam(ep, nil)
		return param, preferred, param != ""
	})
	probed := 0
	for _, pt := range points {
		if len(out) >= 5 {
			break
		}
		probed++
		base, err := c.Get(spec.ProbeURL(pt.Endpoint.URL, pt.Param, "shikari-inert-baseline"))
		if err != nil || base == nil {
			skips = append(skips, "baseline fetch failed: "+pt.Endpoint.URL)
			continue
		}
		// Plain-form control: literal slash form of the marker.
		plainBlocked := false
		if plain, perr := c.Get(rawProbeURL(pt.Endpoint.URL, pt.Param, decodedTarget)); perr == nil && plain != nil {
			plainBlocked = plain.Status == 400 || plain.Status == 403 ||
				(plain.Status == 200 && !strings.Contains(plain.Body, decodedTarget) && !strings.Contains(plain.Body, spec.Marker))
		}
		arms := []struct {
			name, raw string
			detect    func(string, string) bool
			title     string
		}{
			{"double-encoded", doubleEncoded, detectDoubleEncoded,
				"Encoding transformation: double-encoded marker decoded and reflected"},
			{"unicode-normalised", fullwidthProbe, detectUnicodeNormalised,
				"Encoding transformation: unicode marker normalised and reflected"},
		}
		for _, arm := range arms {
			if len(out) >= 5 {
				break
			}
			probeURL := rawProbeURL(pt.Endpoint.URL, pt.Param, arm.raw)
			res, err := c.Get(probeURL)
			if err != nil || res == nil {
				skips = append(skips, "probe fetch failed: "+probeURL)
				continue
			}
			if res.Status != 200 {
				continue
			}
			if arm.detect(res.Body, base.Body) {
				n++
				sev, tier := "Info", "reflection only (no sink differential proven)"
				if plainBlocked {
					sev, tier = "Low", "differential: plain literal form blocked/stripped while encoded form reflected"
				}
				out = append(out, spec.Cand(spec.IDFor("BC16", n), "bc_encoding-transformations",
					arm.title, probeURL, sev, "Low", "A03:2021-Injection", "CWE-176",
					"probe: "+pt.Param+"="+arm.raw+" ("+arm.name+") - server reflected the decoded/normalised marker; inert baseline has no marker; "+tier+". Inert marker only, nothing smuggled to a sink."))
			}
		}
	}
	if total > probed {
		skips = append(skips, spec.CapNote("bc16", total, probed))
	}
	if len(out) == 0 {
		skips = append(skips, "no encoding-transformation signal on probed endpoints")
	}
	return out, skips
}

// Reconfirm re-sends the exact encoded probe (rebuilt from the
// candidate URL, which carries the raw probe value) and checks the
// decoded/normalised marker is reflected again. The probe type is
// read from the URL, so a still-encoded body can never satisfy the
// unicode check by merely containing the marker substring.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	res, err := c.Get(cd.URL)
	if err != nil {
		return false, "re-probe request failed: " + err.Error()
	}
	if res == nil {
		return false, "re-probe returned no response"
	}
	switch {
	case strings.Contains(cd.URL, "%252F"):
		if detectDoubleEncoded(res.Body, "") {
			return true, "reproduced: double-encoded marker decoded and reflected again"
		}
	case strings.Contains(cd.URL, "%EF%BC%B3"):
		if detectUnicodeNormalised(res.Body, "") {
			return true, "reproduced: unicode marker normalised and reflected again"
		}
	default:
		if detectDoubleEncoded(res.Body, "") || detectUnicodeNormalised(res.Body, "") {
			return true, "reproduced: encoded marker decoded and reflected again"
		}
	}
	return false, "no decoded marker reflection on re-probe"
}
