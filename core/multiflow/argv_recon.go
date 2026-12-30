package multiflow

// Recon argv builders: one DISTINCT argv per seeded recon
// variant (20/20, pairwise-tested). Legacy flowargv collapsed
// each tool's variants into one shape (subfinder -all only,
// katana -headless only, dnsx/httpx identical); here the flow
// id alone decides the shape and attrs carry only validated
// payload (ports csv, sources csv, roots csv, wordlist path,
// session marker).
//
// Safety shape, same as argv.go: []string, never a shell
// string. Host/URL validation is fail-closed (no leading
// dash, no userinfo, http/https only, no whitespace/control),
// so a target or attr can never smuggle a flag. Rate is
// capped into argv via each tool's -rl (all four support
// it); rate <= 0 derives the safest rate (1). The own-session
// secret NEVER enters argv: auth variants carry the literal
// placeholder SessionHeaderPlaceholder, which the runner
// substitutes at exec time and must never ledger.

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// SessionHeaderPlaceholder is the argv token the runner
// replaces with the own-session header at exec time. It is
// deliberately not a real header, so an unsubstituted argv
// fails visibly instead of silently probing unauthenticated.
const SessionHeaderPlaceholder = "{{session-header}}"

func validDomainList(csv string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, part := range strings.Split(csv, ",") {
		part = strings.ToLower(strings.TrimSpace(part))
		if part == "" {
			continue
		}
		if !validHost(part) || !strings.Contains(part, ".") {
			return nil, fmt.Errorf("invalid domain %q", part)
		}
		if !seen[part] {
			seen[part] = true
			out = append(out, part)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no domains")
	}
	return out, nil
}

func validSources(csv string) (string, error) {
	seen := map[string]bool{}
	var out []string
	for _, part := range strings.Split(csv, ",") {
		part = strings.ToLower(strings.TrimSpace(part))
		if part == "" {
			continue
		}
		if strings.HasPrefix(part, "-") {
			return "", fmt.Errorf("invalid source %q", part)
		}
		for _, r := range part {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return "", fmt.Errorf("invalid source %q", part)
			}
		}
		if !seen[part] {
			seen[part] = true
			out = append(out, part)
		}
	}
	if len(out) == 0 {
		return "", fmt.Errorf("no sources")
	}
	return strings.Join(out, ","), nil
}

func validWordlistPath(p string) bool {
	p = strings.TrimSpace(p)
	if p == "" || strings.HasPrefix(p, "-") {
		return false
	}
	for _, r := range p {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || strings.ContainsRune("._-/\\:", r)
		if !ok {
			return false
		}
	}
	return true
}

// reconURL validates/normalises a target into an http(s) URL.
// A bare host becomes https://host/; a URL must parse, carry
// no userinfo, and have a valid host. Anything else (flag
// smuggling, scheme tricks, whitespace) is refused.
func reconURL(target string, attrs map[string]string) (string, error) {
	raw := strings.TrimSpace(attrs["url"])
	if raw == "" {
		raw = strings.TrimSpace(target)
	}
	if raw == "" || strings.HasPrefix(raw, "-") ||
		strings.ContainsAny(raw, " \t\r\n\x00") {
		return "", fmt.Errorf("invalid target %q", raw)
	}
	if !strings.Contains(raw, "://") {
		if !validHost(raw) {
			return "", fmt.Errorf("invalid host %q", raw)
		}
		return "https://" + strings.ToLower(raw) + "/", nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") ||
		u.User != nil || !validHost(u.Hostname()) {
		return "", fmt.Errorf("invalid url %q", raw)
	}
	if u.Port() != "" {
		if _, err := strconv.Atoi(u.Port()); err != nil {
			return "", fmt.Errorf("invalid url port %q", raw)
		}
	}
	return u.String(), nil
}

func reconHost(target string) (string, error) {
	host := strings.ToLower(strings.TrimSpace(target))
	if !validHost(host) {
		return "", fmt.Errorf("invalid host %q", target)
	}
	return host, nil
}

// BuildReconArgv builds the argv for one recon variant job.
// target is the job target (root domain, host, or URL by
// tool); attrs is the trigger signal payload. Missing
// required payload (ports, sources, roots, wordlist, own
// session) is a named error, never a defaulted argv.
func BuildReconArgv(flowID, target string, attrs map[string]string, rate int) ([]string, error) {
	if attrs == nil {
		attrs = map[string]string{}
	}
	if rate <= 0 {
		rate = 1
	}
	r := strconv.Itoa(rate)
	switch flowID {
	// ---- subfinder ----
	case "subfinder.passive-union", "subfinder.all-sources-deep",
		"subfinder.f3-recursive-zones", "subfinder.f4-source-targeted",
		"subfinder.f5-multi-root-estate":
		domains := target
		if flowID == "subfinder.f5-multi-root-estate" {
			domains = attrs["roots"]
			if domains == "" {
				return nil, fmt.Errorf("%s needs attrs roots (multi-root set)", flowID)
			}
		}
		list, err := validDomainList(domains)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", flowID, err)
		}
		// Single-root variants stay single-root and the
		// multi-root variant stays multi-root, so their argv
		// can never collapse into each other.
		if flowID == "subfinder.f5-multi-root-estate" && len(list) < 2 {
			return nil, fmt.Errorf("%s needs >=2 roots, got %d", flowID, len(list))
		}
		if flowID != "subfinder.f5-multi-root-estate" && len(list) != 1 {
			return nil, fmt.Errorf("%s is single-root, got %d domains", flowID, len(list))
		}
		argv := []string{"subfinder", "-d", strings.Join(list, ",")}
		switch flowID {
		case "subfinder.all-sources-deep":
			argv = append(argv, "-all")
		case "subfinder.f3-recursive-zones":
			argv = append(argv, "-recursive")
		case "subfinder.f4-source-targeted":
			src, err := validSources(attrs["sources"])
			if err != nil {
				return nil, fmt.Errorf("%s needs attrs sources: %w", flowID, err)
			}
			argv = append(argv, "-sources", src)
		}
		maxTime := "3"
		if flowID == "subfinder.all-sources-deep" {
			maxTime = "10"
		}
		return append(argv, "-silent", "-json", "-rl", r,
			"-timeout", "15", "-max-time", maxTime, "-duc"), nil
	// ---- dnsx (host on stdin except wildcard/brute) ----
	case "dnsx.resolve-gate", "dnsx.cname-takeover-map",
		"dnsx.f3-wildcard-detection", "dnsx.f4-record-sweep", "dnsx.f5-brute":
		host, err := reconHost(target)
		if err != nil {
			return nil, err
		}
		// NEXT129: operator-configured resolver rides every
		// dnsx flow (-r ip[:port], --help verified); absent
		// config keeps the system resolver, never invented.
		resolver := []string{}
		if v := strings.TrimSpace(attrs["dns_resolver"]); v != "" {
			resolver = []string{"-r", v}
		}
		withResolver := func(argv []string) []string {
			return append(argv, resolver...)
		}
		switch flowID {
		case "dnsx.resolve-gate":
			return withResolver([]string{"dnsx", "-silent", "-json", "-a", "-aaaa", "-cname",
				"-rl", r, "-t", "10", "-duc", "-omit-raw", "-retry", "1", "-timeout", "3s"}), nil
		case "dnsx.cname-takeover-map":
			// -a/-aaaa beside -cname: dangling proof is
			// CNAME with no address (NEXT129 producer).
			return withResolver([]string{"dnsx", "-silent", "-json", "-a", "-aaaa", "-cname", "-resp",
				"-rl", r, "-t", "10", "-duc", "-omit-raw", "-retry", "1", "-timeout", "3s"}), nil
		case "dnsx.f3-wildcard-detection":
			return withResolver([]string{"dnsx", "-d", host, "-wd", host, "-silent", "-json", "-a",
				"-rl", r, "-t", "10", "-duc", "-omit-raw", "-retry", "1", "-timeout", "3s"}), nil
		case "dnsx.f4-record-sweep":
			return withResolver([]string{"dnsx", "-silent", "-json", "-mx", "-txt", "-ns", "-soa",
				"-srv", "-ptr", "-rl", r, "-t", "10", "-duc", "-omit-raw",
				"-retry", "1", "-timeout", "3s"}), nil
		default: // dnsx.f5-brute
			if !validWordlistPath(attrs["wordlist"]) {
				return nil, fmt.Errorf("%s needs attrs wordlist (valid path); brute never defaults a wordlist", flowID)
			}
			return withResolver([]string{"dnsx", "-d", host, "-w", strings.TrimSpace(attrs["wordlist"]),
				"-silent", "-json", "-a", "-aaaa", "-rl", r, "-t", "10", "-duc",
				"-omit-raw", "-retry", "1", "-timeout", "3s"}), nil
		}
	// ---- httpx ----
	case "httpx.live-fingerprint", "httpx.auth-delta",
		"httpx.f2-non-standard-web-ports", "httpx.f3-redirect-mapping",
		"httpx.f4-pivot-fingerprints":
		u, err := reconURL(target, attrs)
		if err != nil {
			return nil, err
		}
		base := []string{"httpx", "-u", u, "-silent", "-json"}
		tail := []string{"-rl", r, "-t", "10", "-duc", "-timeout", "10", "-retries", "1"}
		switch flowID {
		case "httpx.live-fingerprint":
			return append(append(base, "-td", "-title", "-sc", "-cl", "-location", "-ws"), tail...), nil
		case "httpx.auth-delta":
			if attrs["session"] != "own" {
				return nil, fmt.Errorf("%s blocked: session-missing (own session required, fake run nahi)", flowID)
			}
			return append(append(base, "-H", SessionHeaderPlaceholder,
				"-td", "-title", "-sc", "-cl"), tail...), nil
		case "httpx.f2-non-standard-web-ports":
			ports, err := ParsePortsCSV(attrs["ports"])
			if err != nil {
				return nil, fmt.Errorf("%s needs attrs ports (non-standard set): %w", flowID, err)
			}
			return append(append(base, "-p", portsCSV(ports),
				"-td", "-title", "-sc"), tail...), nil
		case "httpx.f3-redirect-mapping":
			return append(append(base, "-fr", "-maxr", "5", "-location", "-sc"), tail...), nil
		default: // httpx.f4-pivot-fingerprints
			return append(append(base, "-favicon", "-jarm", "-cdn", "-asn", "-cname"), tail...), nil
		}
	// ---- katana ----
	case "katana.standard-unauth", "katana.auth-recrawl", "katana.headless-spa",
		"katana.f4-js-deep", "katana.f5-known-files-sweep":
		u, err := reconURL(target, attrs)
		if err != nil {
			return nil, err
		}
		base := []string{"katana", "-u", u, "-jsonl", "-silent"}
		tail := []string{"-rl", r, "-c", "2", "-p", "1", "-duc",
			"-timeout", "5", "-retry", "0", "-fs", "fqdn", "-or", "-ob", "-mdp", "500"}
		switch flowID {
		case "katana.standard-unauth":
			return append(append(base, "-d", "3", "-jc"), tail...), nil
		case "katana.auth-recrawl":
			if attrs["session"] != "own" {
				return nil, fmt.Errorf("%s blocked: session-missing (own session required, fake run nahi)", flowID)
			}
			return append(append(base, "-H", SessionHeaderPlaceholder, "-d", "2", "-jc"), tail...), nil
		case "katana.headless-spa":
			return append(append(base, "-headless", "-d", "2", "-jc"), tail...), nil
		case "katana.f4-js-deep":
			return append(append(base, "-d", "5", "-jc", "-jsl", "-aff"), tail...), nil
		default: // katana.f5-known-files-sweep
			return append(append(base, "-kf", "all", "-d", "1"), tail...), nil
		}
	default:
		return nil, fmt.Errorf("unknown recon variant %q", flowID)
	}
}
