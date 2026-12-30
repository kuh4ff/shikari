package main

// NEXT29 Lane B applicability producers: tech.known,
// surface.waf, lang:python/lang:go, and the WAF/CDN/LB
// tool-output chain into surface.proxy (smuggler gate).
//
//   - tech.known: an observed named tech fingerprint (store
//     host Tech, httpx tech[]/webserver). Extension/plugin/
//     tech-shard flows (ffuf.f2, afrog.f3, nikto.f4,
//     dirsearch.f1, whatweb.f3, favirecon.f2) need stack
//     evidence; host.live alone made them fire zabardasti.
//     FP control: empty/unknown/none tech strings mint
//     nothing; a live host with no fingerprint mints nothing.
//   - surface.waf: WAF evidence from a WAF/CDN tool verdict
//     (cdncheck waf, wafw00f waf_name / "is behind" line,
//     wafme0w detected+name) or a WAF tech fingerprint on an
//     in-scope store host. Block-signature / findall flows
//     (wafme0w.f3, wafw00f.f2) wait for it. FP control:
//     negative verdicts (cdn/waf false, "No WAF detected",
//     detected:false) mint nothing, and a plain origin
//     banner (nginx/apache) is not a WAF.
//   - surface.proxy chain: the same positive CDN/WAF/LB
//     verdicts (cdncheck cdn, wafw00f/wafme0w WAF, lbd
//     load-balancing conclusion) mint surface.proxy, so
//     smuggler.f1 / naabu.f2 / lbd.f3 select from tool
//     evidence in the same run, not only from store CNAME/
//     tech facts at a checkpoint. FP control: lbd
//     "does NOT use Load-balancing" and per-method
//     "Checking for..." lines mint nothing; only the
//     conclusion line decides (batch02 lesson).
//   - lang:python / lang:go: language sub-gate for SAST
//     (bandit, gosec, govulncheck). Minted only from the
//     staged artefact itself: archive member names
//     (zip/tar/tar.gz) or the staged file name proving
//     source/manifest presence ( *.py, requirements*.txt,
//     pyproject.toml, setup.py, Pipfile / *.go, go.mod ), or
//     the Go buildinfo marker inside a staged binary.
//     FP control: language words inside file CONTENT
//     (README prose, docs/python-guide.md, app.py.txt)
//     mint nothing; a staged repo with no Python source
//     never selects bandit, and vice versa for Go.

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/url"
	"path"
	"strings"

	"shikari/core"
	"shikari/core/multiflow"
)

// lane29TechKnown reports whether an observed tech string is
// a named fingerprint. Version suffixes are fine
// ("Python:3.12.3"); placeholders are not evidence.
func lane29TechKnown(tech string) (string, bool) {
	t := strings.ToLower(strings.TrimSpace(tech))
	switch t {
	case "", "-", "unknown", "none", "n/a", "null":
		return "", false
	}
	if len(t) < 2 {
		return "", false
	}
	for _, r := range t {
		if r >= 'a' && r <= 'z' {
			return t, true
		}
	}
	return "", false
}

var lane29WAFTechNames = []string{
	"cloudflare", "akamai", "imperva", "incapsula", "sucuri",
	"modsecurity", "mod_security", "wordfence", "aws waf",
	"azure waf", "f5 big-ip", "barracuda", "fortiweb",
}

// lane29WAFSurface reports WAF evidence in observed tech
// fingerprints. Origin banners (nginx/apache/python) are
// not in the list and mint nothing.
func lane29WAFSurface(tech []string) (string, bool) {
	for _, t := range tech {
		lt := strings.ToLower(strings.TrimSpace(t))
		for _, name := range lane29WAFTechNames {
			if strings.Contains(lt, name) {
				return "tech:" + name, true
			}
		}
	}
	return "", false
}

// lane29MemberLang classifies one archive member / file name
// by exact source-or-manifest shape. Suffix-exact: app.py.txt
// and docs/python-guide.md classify as nothing.
func lane29MemberLang(name string) string {
	base := strings.ToLower(path.Base(strings.ReplaceAll(name, "\\", "/")))
	switch {
	case base == "go.mod" || strings.HasSuffix(base, ".go"):
		return "go"
	case base == "pyproject.toml" || base == "setup.py" ||
		base == "pipfile" || strings.HasSuffix(base, ".py") ||
		(base == "requirements.txt" ||
			(strings.HasPrefix(base, "requirements") &&
				strings.HasSuffix(base, ".txt"))):
		return "python"
	}
	return ""
}

const lane29MemberCap = 10000

// lane29StagedLangs inspects a validated staged artefact for
// language evidence, returning lang -> first evidence member.
// Only member NAMES are read (zip/tar listings, never member
// content), plus the Go buildinfo marker for staged
// binaries. Unparseable archives yield no language: the
// file.staged signal still stands, SAST flows stay
// signal-absent by name instead of guessing.
func lane29StagedLangs(kind, rel string, raw []byte) map[string]string {
	out := map[string]string{}
	add := func(name string) {
		if lang := lane29MemberLang(name); lang != "" {
			if _, ok := out[lang]; !ok {
				out[lang] = name
			}
		}
	}
	if kind == "binary" {
		// Go binaries carry the buildinfo magic; a random
		// staged binary without it proves no language.
		if bytes.Contains(raw, []byte("Go buildinf:")) {
			out["go"] = "go-buildinfo-marker"
		}
		return out
	}
	if kind != "repo" {
		return out
	}
	add(rel)
	if zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw))); err == nil {
		for i, f := range zr.File {
			if i >= lane29MemberCap {
				break
			}
			add(f.Name)
		}
		return out
	}
	var tr *tar.Reader
	if gz, err := gzip.NewReader(bytes.NewReader(raw)); err == nil {
		tr = tar.NewReader(gz)
		defer gz.Close()
	} else {
		tr = tar.NewReader(bytes.NewReader(raw))
	}
	for i := 0; i < lane29MemberCap; i++ {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		if hdr != nil {
			add(hdr.Name)
		}
	}
	return out
}

// lane29VerdictPositive reads a cdncheck-style verdict value
// (bool or string across versions): true / "yes" / a provider
// name is positive; false / "no" / "none" / empty is not.
func lane29VerdictPositive(v any) (string, bool) {
	switch t := v.(type) {
	case bool:
		if t {
			return "yes", true
		}
	case string:
		s := strings.TrimSpace(t)
		switch strings.ToLower(s) {
		case "", "no", "false", "none", "null", "-":
			return "", false
		}
		return s, true
	}
	return "", false
}

// lane29ParseVerdictOutput mints surface.waf / surface.proxy
// from WAF/CDN/LB tool verdicts. Restricted to the tools
// whose verdict shapes are known (cdncheck, wafw00f,
// wafme0w, lbd); a waf-shaped field in any other tool's JSON
// is not evidence. In-scope hosts only.
func lane29ParseVerdictOutput(job multiflow.Job, out []byte, s *core.Scope) []multiflow.Signal {
	switch job.Tool {
	case "cdncheck", "wafw00f", "wafme0w", "lbd":
	default:
		return nil
	}
	var sigs []multiflow.Signal
	seen := map[string]bool{}
	add := func(kind, host, via string) {
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" || s == nil || !s.HostAllowed(host) {
			return
		}
		// One signal per kind+host: cdn and waf verdicts
		// on the same host are one proxy fact, not two jobs.
		key := kind + "\x00" + host
		if seen[key] {
			return
		}
		seen[key] = true
		sigs = append(sigs, multiflow.Signal{
			Kind:        kind,
			Target:      host,
			Fingerprint: multiflow.Fingerprint(host, kind, via),
			Attrs: map[string]string{
				"host": host, "via": via, "source_tool": job.Tool,
			},
		})
	}
	jobHost := strings.ToLower(strings.TrimSpace(job.Target))
	if u, err := url.Parse(jobHost); err == nil && u.Hostname() != "" {
		jobHost = strings.ToLower(u.Hostname())
	}
	// NEXT123: wafw00f 2.4.2 -f json emits a pretty-printed
	// top-level array; line-wise parsing never sees an object.
	// A whole-document JSON array of objects is normalized to
	// one compact object per line so the verdict logic below
	// (incl. detected:false FP control) applies unchanged.
	if trim := strings.TrimSpace(string(out)); strings.HasPrefix(trim, "[") {
		var arr []map[string]any
		if json.Unmarshal([]byte(trim), &arr) == nil && len(arr) > 0 {
			var lines []string
			for _, obj := range arr {
				if b, err := json.Marshal(obj); err == nil {
					lines = append(lines, string(b))
				}
			}
			if len(lines) > 0 {
				out = []byte(strings.Join(lines, "\n"))
			}
		}
	}

	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)

		if !strings.HasPrefix(line, "{") && !strings.HasPrefix(line, "[{") {
			switch job.Tool {
			case "lbd":
				// Conclusion line only; per-method
				// "Checking for..." lines and the
				// negative conclusion mint nothing.
				if strings.Contains(lower, "does not use load-balancing") ||
					strings.Contains(lower, "does not use load balancing") {
					continue
				}
				if strings.Contains(lower, "does load-balancing") ||
					strings.Contains(lower, "uses load balancing") {
					host := jobHost
					if fields := strings.Fields(lower); len(fields) > 0 &&
						multiflowHostnameRe.MatchString(fields[0]) {
						host = fields[0]
					}
					add("surface.proxy", host, "lbd:load-balancing")
				}
			case "wafw00f":
				// "[+] The site <url> is behind <X> WAF."
				// "[-] No WAF detected" mints nothing.
				if strings.Contains(lower, "no waf detected") ||
					!strings.Contains(lower, "is behind") {
					continue
				}
				host := jobHost
				for _, raw := range multiflowURLRe.FindAllString(line, -1) {
					if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
						host = strings.ToLower(u.Hostname())
						break
					}
				}
				add("surface.waf", host, "wafw00f:is-behind")
				add("surface.proxy", host, "wafw00f:is-behind")
			}
			continue
		}

		// JSON verdicts: one object per line (cdncheck,
		// wafme0w) or a top-level array (wafw00f -o json).
		var objs []map[string]any
		var single map[string]any
		if json.Unmarshal([]byte(line), &single) == nil {
			objs = append(objs, single)
		} else {
			var arr []map[string]any
			if json.Unmarshal([]byte(line), &arr) == nil {
				objs = append(objs, arr...)
			}
		}
		for _, obj := range objs {
			host := strings.ToLower(jsonField(obj, "host", "hostname", "target", "url", "input"))
			if u, err := url.Parse(host); err == nil && u.Hostname() != "" {
				host = strings.ToLower(u.Hostname())
			}
			if host == "" {
				host = jobHost
			}
			switch job.Tool {
			case "cdncheck":
				if name, ok := lane29VerdictPositive(obj["cdn_name"]); ok {
					add("surface.proxy", host, "cdncheck:cdn:"+strings.ToLower(name))
				} else if name, ok := lane29VerdictPositive(obj["cdn"]); ok {
					add("surface.proxy", host, "cdncheck:cdn:"+strings.ToLower(name))
				}
				if name, ok := lane29VerdictPositive(obj["waf_name"]); ok {
					add("surface.waf", host, "cdncheck:waf:"+strings.ToLower(name))
					add("surface.proxy", host, "cdncheck:waf:"+strings.ToLower(name))
				} else if name, ok := lane29VerdictPositive(obj["waf"]); ok {
					add("surface.waf", host, "cdncheck:waf:"+strings.ToLower(name))
					add("surface.proxy", host, "cdncheck:waf:"+strings.ToLower(name))
				}
			case "wafw00f":
				// NEXT123 real shape: {detected, firewall,
				// manufacturer, url}; detected:false beside a
				// firewall name mints nothing.
				if det, present := obj["detected"]; present {
					if isDet, isBool := det.(bool); isBool && !isDet {
						continue
					}
				}
				if name, ok := lane29VerdictPositive(obj["firewall"]); ok {
					add("surface.waf", host, "wafw00f:"+strings.ToLower(name))
					add("surface.proxy", host, "wafw00f:"+strings.ToLower(name))
				} else if name, ok := lane29VerdictPositive(obj["waf_name"]); ok {
					add("surface.waf", host, "wafw00f:"+strings.ToLower(name))
					add("surface.proxy", host, "wafw00f:"+strings.ToLower(name))
				}
			case "wafme0w":
				// detected:false is an explicit negative:
				// a waf field beside it mints nothing.
				if det, present := obj["detected"]; present {
					if isDet, isBool := det.(bool); isBool && !isDet {
						continue
					}
				}
				if name, ok := lane29VerdictPositive(obj["waf"]); ok {
					add("surface.waf", host, "wafme0w:"+strings.ToLower(name))
					add("surface.proxy", host, "wafme0w:"+strings.ToLower(name))
				}
				if outcome, ok := obj["outcome"].(map[string]any); ok {
					if matches, ok := outcome["matches"].([]any); ok {
						for _, m := range matches {
							if mm, ok := m.(map[string]any); ok {
								if name, ok := lane29VerdictPositive(mm["product"]); ok {
									add("surface.waf", host, "wafme0w:"+strings.ToLower(name))
									add("surface.proxy", host, "wafme0w:"+strings.ToLower(name))
								}
							}
						}
					}
				}
			}
		}
	}
	return sigs
}
