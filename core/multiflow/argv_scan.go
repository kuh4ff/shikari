package multiflow

// Argv builders for the scan variant table (scan.go). Each of
// the 26 variants builds a DISTINCT argv -- the audit RC-3
// failure was variants collapsing into one shape, so the test
// suite joins every argv and fails on any duplicate pair.
//
// Inputs come from the trigger signal's Attrs (the job payload)
// plus target. Missing input is a named gap error
// ("missing-input:<flow> needs <name>"), never a guessed
// wordlist/template/URL: a fake argv would run a scan nobody
// asked for and journal it as the variant. Validation is
// fail-closed: URLs must be http/https with a real host and no
// userinfo, paths/params/tags/extensions must not look like
// flags, headers must be one "Name: value" line with no CRLF.
//
// Attrs contract (producer: multiflow_signals_scan.go; the
// execution lane may add file attrs at run time):
//
//	url          concrete endpoint/candidate URL
//	base_url     host base URL for content/vhost fuzzing
//	host, domain vhost domain / host name
//	wordlist     ffuf/arjun wordlist path
//	extensions   observed extension csv (".php,.asp")
//	param        single parameter name (dalfox/ffuf pin)
//	params       known parameter csv (arjun --include)
//	template     nuclei template file or shard dir
//	tech, tags   nuclei tech tag csv
//	oast_url     own collaborator URL (dalfox -b)
//	oast_server  own interactsh server host (nuclei)
//	header       own-session "Name: value" (caller redacts
//	             it in any ledger, sqlmap --headers precedent)
//	output_file  arjun -oJ path
//	import_file  arjun -i staged import file
//	data         stored-form body "field=value" (dalfox)
//	chunk_size   arjun chunk size (default 10, builder policy)
//
// Rate discipline mirrors the legacy runners: scope rate is
// capped, never raised -- scan cap 5 req/s (arjun/dalfox legacy
// cap), nuclei DAST capped at 2 (flowargv discipline). rate<=0
// derives the safest rate (1), never the fastest.

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

const scanRateCap = 5
const dastRateCap = 2

func scanGap(flowID, name string) error {
	return fmt.Errorf("missing-input:%s needs %s", flowID, name)
}

func scanInvalid(flowID, name, val string) error {
	return fmt.Errorf("invalid-input:%s %s %q", flowID, name, val)
}

func cappedRate(rate, cap int) int {
	if rate <= 0 {
		return 1
	}
	if rate > cap {
		return cap
	}
	return rate
}

// validScanURL accepts only absolute http/https URLs with a
// valid host (optional port), no userinfo, no whitespace or
// control characters. Anything else fails closed.
func validScanURL(raw string) bool {
	if raw == "" || strings.HasPrefix(raw, "-") {
		return false
	}
	for _, r := range raw {
		if r <= ' ' || r == 0x7f {
			return false
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	return validHost(u.Host)
}

func scanURL(flowID, target string, attrs map[string]string, keys ...string) (string, error) {
	for _, k := range keys {
		if v := strings.TrimSpace(attrs[k]); v != "" {
			if !validScanURL(v) {
				return "", scanInvalid(flowID, k, v)
			}
			return v, nil
		}
	}
	if validScanURL(target) {
		return target, nil
	}
	return "", scanGap(flowID, keys[0]+" (http/https URL; target alone is not a URL)")
}

func scanPath(flowID, name string, attrs map[string]string) (string, error) {
	v := strings.TrimSpace(attrs[name])
	if v == "" {
		return "", scanGap(flowID, name)
	}
	if strings.HasPrefix(v, "-") || strings.ContainsAny(v, "\r\n\x00") {
		return "", scanInvalid(flowID, name, v)
	}
	return v, nil
}

func scanToken(flowID, name, v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", scanGap(flowID, name)
	}
	for _, r := range v {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.' || r == ','
		if !ok {
			return "", scanInvalid(flowID, name, v)
		}
	}
	if strings.HasPrefix(v, "-") || strings.HasPrefix(v, ",") || strings.HasSuffix(v, ",") {
		return "", scanInvalid(flowID, name, v)
	}
	return v, nil
}

func scanHeader(flowID string, attrs map[string]string) (string, error) {
	v := strings.TrimSpace(attrs["header"])
	if v == "" {
		return "", scanGap(flowID, "header (own-session header; never invented)")
	}
	i := strings.Index(v, ":")
	if i <= 0 || strings.ContainsAny(v, "\r\n\x00") {
		return "", scanInvalid(flowID, "header", v)
	}
	if _, err := scanToken(flowID, "header-name", v[:i]); err != nil {
		return "", err
	}
	if strings.TrimSpace(v[i+1:]) == "" {
		return "", scanInvalid(flowID, "header", v)
	}
	return v, nil
}

// scanHeaderOptional validates the own-session header when
// present (master-wave IDOR/AUTH lane: auth rides to every
// scan tool whose argv supports it, not only the dedicated
// authenticated flows). "" = no session captured; the flow
// runs unauthenticated exactly as before, never blocked.
func scanHeaderOptional(flowID string, attrs map[string]string) (string, error) {
	if strings.TrimSpace(attrs["header"]) == "" {
		return "", nil
	}
	return scanHeader(flowID, attrs)
}

// BuildScanArgv builds the argv for one scan variant job.
// flowID must be a ScanVariants FlowID; unknown ids error.
func BuildScanArgv(flowID, target string, attrs map[string]string, rate int) ([]string, error) {
	if attrs == nil {
		attrs = map[string]string{}
	}
	r := strconv.Itoa(cappedRate(rate, scanRateCap))

	switch flowID {
	// ---- ffuf -------------------------------------------
	case "ffuf.content-precision", "ffuf.f2-extension-pass", "ffuf.f3-recursive":
		base, err := scanURL(flowID, target, attrs, "base_url", "url")
		if err != nil {
			return nil, err
		}
		wl, err := scanPath(flowID, "wordlist", attrs)
		if err != nil {
			return nil, err
		}
		u := base
		if !strings.Contains(u, "FUZZ") {
			u = strings.TrimSuffix(u, "/") + "/FUZZ"
		}
		// NEXT22: -noninteractive + -maxtime bound, parity
		// with flowargv/wave9/orchestrate ffuf argv. This
		// multiflow hunt path was the one ffuf argv left
		// unbounded: a silent run could only end by
		// toolwatch/watchdog kill at 0 bytes.
		argv := []string{"ffuf", "-u", u, "-w", wl, "-mc", "200,301,302,403",
			"-s", "-json", "-rate", r, "-t", "2", "-ac", "-timeout", "5",
			"-noninteractive", "-maxtime", "300"}
		if hdr, herr := scanHeaderOptional(flowID, attrs); herr != nil {
			return nil, herr
		} else if hdr != "" {
			argv = append(argv, "-H", hdr)
		}
		switch flowID {
		case "ffuf.f2-extension-pass":
			ext, err := scanToken(flowID, "extensions", attrs["extensions"])
			if err != nil {
				return nil, err
			}
			parts := strings.Split(ext, ",")
			for i, p := range parts {
				if !strings.HasPrefix(p, ".") {
					parts[i] = "." + p
				}
			}
			argv = append(argv, "-e", strings.Join(parts, ","))
		case "ffuf.f3-recursive":
			argv = append(argv, "-recursion", "-recursion-depth", "2")
		}
		return argv, nil

	case "ffuf.vhost":
		base, err := scanURL(flowID, target, attrs, "base_url", "url")
		if err != nil {
			return nil, err
		}
		wl, err := scanPath(flowID, "wordlist", attrs)
		if err != nil {
			return nil, err
		}
		domain := strings.TrimSpace(attrs["domain"])
		if domain == "" {
			domain = strings.TrimSpace(attrs["host"])
		}
		if domain == "" {
			if u, perr := url.Parse(base); perr == nil {
				domain = u.Hostname()
			}
		}
		if !validHost(domain) {
			return nil, scanGap(flowID, "domain (vhost suffix)")
		}
		return []string{"ffuf", "-u", base, "-H", "Host: FUZZ." + domain,
			"-w", wl, "-mc", "200,301,302,403", "-s", "-json", "-rate", r,
			"-t", "2", "-ac", "-timeout", "5", "-noninteractive", "-maxtime", "300"}, nil

	case "ffuf.param-fuzz":
		raw, err := scanURL(flowID, target, attrs, "url")
		if err != nil {
			return nil, err
		}
		param, err := scanToken(flowID, "param", attrs["param"])
		if err != nil {
			return nil, err
		}
		wl, err := scanPath(flowID, "wordlist", attrs)
		if err != nil {
			return nil, err
		}
		u, _ := url.Parse(raw)
		q := u.Query()
		q.Set(param, "FUZZ")
		u.RawQuery = q.Encode()
		// Next10: param-fuzz par -ac nahi -- echo endpoint
		// calibration sab filter kar deti thi (lab proof
		// NEXT10.md). -json NDJSON parser ke liye.
		return []string{"ffuf", "-u", u.String(), "-w", wl,
			"-mc", "200,301,302,403", "-s", "-json", "-rate", r, "-t", "2",
			"-timeout", "5", "-noninteractive", "-maxtime", "300"}, nil

	// ---- arjun ------------------------------------------
	case "arjun.hidden-params", "arjun.json-body-params", "arjun.f3-import-mode",
		"arjun.f4-passive", "arjun.f5-stable", "arjun.fb1-ranked-get-flow",
		"arjun.fb2-post-json-flow", "arjun.fb3-authenticated-flow",
		"arjun.fb4-chunk-retry-flow":
		out, err := scanPath(flowID, "output_file", attrs)
		if err != nil {
			return nil, err
		}
		var argv []string
		if flowID == "arjun.f3-import-mode" {
			imp, err := scanPath(flowID, "import_file", attrs)
			if err != nil {
				return nil, err
			}
			argv = []string{"arjun", "-i", imp}
		} else {
			raw, err := scanURL(flowID, target, attrs, "url")
			if err != nil {
				return nil, err
			}
			argv = []string{"arjun", "-u", raw}
		}
		switch flowID {
		case "arjun.f4-passive":
			wl, err := scanPath(flowID, "wordlist", attrs)
			if err != nil {
				return nil, err
			}
			argv = append(argv, "-m", "GET", "-w", wl)
		case "arjun.fb3-authenticated-flow":
			hdr, err := scanHeader(flowID, attrs)
			if err != nil {
				return nil, err
			}
			argv = append(argv, "--headers", hdr)
		case "arjun.hidden-params", "arjun.json-body-params", "arjun.fb1-ranked-get-flow",
			"arjun.fb2-post-json-flow", "arjun.f5-stable":
			// hidden-params is the plain unauthenticated run; the
			// authenticated run is fb3. Stamping the session header
			// here made both argv identical (duplicate job, wasted
			// probes). Other flows stay distinct via their own flags.
			if hdr, herr := scanHeaderOptional(flowID, attrs); herr != nil && flowID != "arjun.hidden-params" {
				return nil, herr
			} else if hdr != "" && flowID != "arjun.hidden-params" {
				argv = append(argv, "--headers", hdr)
			}
			if flowID == "arjun.json-body-params" {
				argv = append(argv, "-m", "JSON")
			}
			if flowID == "arjun.fb2-post-json-flow" {
				argv = append(argv, "-m", "POST")
			}
			if flowID == "arjun.f5-stable" {
				argv = append(argv, "--stable")
			}
			if flowID == "arjun.fb1-ranked-get-flow" {
				wl, err := scanPath(flowID, "wordlist", attrs)
				if err != nil {
					return nil, err
				}
				params, err := scanToken(flowID, "params", attrs["params"])
				if err != nil {
					return nil, err
				}
				argv = append(argv, "-m", "GET", "-w", wl, "--include", params)
			}
		case "arjun.fb4-chunk-retry-flow":
			chunk := strings.TrimSpace(attrs["chunk_size"])
			if chunk == "" {
				chunk = "10" // builder policy: small retry chunk
			}
			n, cerr := strconv.Atoi(chunk)
			if cerr != nil || n < 1 || n > 1000 {
				return nil, scanInvalid(flowID, "chunk_size", chunk)
			}
			argv = append(argv, "--chunk-size", strconv.Itoa(n))
		}
		return append(argv, "-oJ", out, "-t", "1", "--rate-limit", r,
			"-T", "10", "--disable-redirects"), nil

	// ---- nuclei -----------------------------------------
	case "nuclei.tech-shard", "nuclei.exposure-shard", "nuclei.dast-fuzz",
		"nuclei.f4-oast-shard", "nuclei.f5-authenticated-shard",
		"nuclei.f6-reconfirm-single-template":
		raw, err := scanURL(flowID, target, attrs, "url", "base_url")
		if err != nil {
			return nil, err
		}
		tmpl, err := scanPath(flowID, "template", attrs)
		if err != nil {
			return nil, err
		}
		rateStr := r
		if flowID == "nuclei.dast-fuzz" {
			rateStr = strconv.Itoa(cappedRate(rate, dastRateCap))
		}
		argv := []string{"nuclei", "-u", raw, "-t", tmpl,
			"-jsonl", "-silent", "-nc", "-disable-update-check"}
		// NEXT115: -o partial-output file (legacy phase374
		// shape) so a timeout/kill still leaves parseable
		// JSONL, and a clean 0-finding shard has a declared
		// output channel the runner parses as proof. The
		// execution lane stamps output_file per job; a caller
		// without one keeps the stdout-only shape.
		if out := strings.TrimSpace(attrs["output_file"]); out != "" {
			if strings.HasPrefix(out, "-") || strings.ContainsAny(out, "\r\n\x00") {
				return nil, scanInvalid(flowID, "output_file", out)
			}
			argv = append(argv, "-o", out)
		}
		if flowID != "nuclei.f4-oast-shard" {
			argv = append(argv, "-no-interactsh")
		}
		// NEXT115: -c 10 -bs 10 legacy alignment. The old
		// -c 1 -bs 1 serialised templates behind the 5/s
		// rate cap (NEXT113 hunt-2: whole http/ dir, 300s
		// timeout, 0 parsed). Concurrency hides latency
		// INSIDE the rate cap; it never raises the rate.
		argv = append(argv, "-timeout", "10", "-rate-limit", rateStr,
			"-c", "10", "-bs", "10", "-or", "-ot", "-retries", "0",
			"-ept", "headless,code,javascript,file")
		const excludeTags = "intrusive,dos,fuzz,bruteforce,default-login"
		switch flowID {
		case "nuclei.tech-shard":
			tags := attrs["tags"]
			if strings.TrimSpace(tags) == "" {
				tags = attrs["tech"]
			}
			tags, err = scanToken(flowID, "tags (tech fingerprint)", tags)
			if err != nil {
				return nil, err
			}
			argv = append(argv, "-tags", tags, "-etags", excludeTags)
		case "nuclei.exposure-shard":
			argv = append(argv, "-severity", "info,low,medium", "-etags", excludeTags)
		case "nuclei.dast-fuzz":
			// Fuzz templates are the point of this shard and
			// the gate is approve:payloads; no -etags here.
			argv = append(argv, "-dast")
		case "nuclei.f4-oast-shard":
			srv := strings.TrimSpace(attrs["oast_server"])
			if srv == "" {
				return nil, scanGap(flowID, "oast_server (own interactsh server)")
			}
			if !validHost(srv) {
				return nil, scanInvalid(flowID, "oast_server", srv)
			}
			argv = append(argv, "-interactsh-server", srv, "-etags", excludeTags)
		case "nuclei.f5-authenticated-shard":
			hdr, err := scanHeader(flowID, attrs)
			if err != nil {
				return nil, err
			}
			argv = append(argv, "-H", hdr, "-etags", excludeTags)
		case "nuclei.f6-reconfirm-single-template":
			// Single named template, no shard filters: the
			// absence is the shape, and the template attr is
			// the one that already matched.
		}
		if flowID != "nuclei.f5-authenticated-shard" {
			if hdr, herr := scanHeaderOptional(flowID, attrs); herr != nil {
				return nil, herr
			} else if hdr != "" {
				argv = append(argv, "-H", hdr)
			}
		}
		return argv, nil

	// ---- dalfox -----------------------------------------
	case "dalfox.reflected-ranked", "dalfox.blind-oast", "dalfox.dom-verify",
		"dalfox.f2-raw-request-authenticated-flow", "dalfox.f3-stored-flow",
		"dalfox.f6-waf-evasion-flow":
		raw, err := scanURL(flowID, target, attrs, "url")
		if err != nil {
			return nil, err
		}
		delay := strconv.Itoa(1000 / cappedRate(rate, scanRateCap))
		argv := []string{"dalfox", "url", raw, "--format", "json",
			"--no-color", "--timeout", "10"}
		if flowID != "dalfox.dom-verify" {
			// DOM verify is the headless execution hand-off;
			// skipping headless would defeat it.
			argv = append(argv, "--skip-headless")
		}
		argv = append(argv, "--skip-mining-all", "--skip-bav",
			"--skip-grepping", "--worker", "1", "--delay", delay,
			"--limit-result", "1")
		switch flowID {
		case "dalfox.reflected-ranked":
			param, err := scanToken(flowID, "param", attrs["param"])
			if err != nil {
				return nil, err
			}
			argv = append(argv, "--context-aware", "--skip-discovery", "-p", param)
		case "dalfox.blind-oast":
			oast, err := scanURL(flowID, "", attrs, "oast_url")
			if err != nil {
				return nil, err
			}
			argv = append(argv, "-b", oast)
		case "dalfox.dom-verify":
			argv = append(argv, "--only-poc", "r")
		case "dalfox.f2-raw-request-authenticated-flow":
			hdr, err := scanHeader(flowID, attrs)
			if err != nil {
				return nil, err
			}
			argv = append(argv, "--context-aware", "-H", hdr)
		case "dalfox.f3-stored-flow":
			data := strings.TrimSpace(attrs["data"])
			if data == "" {
				return nil, scanGap(flowID, "data (stored form body field=value)")
			}
			if !strings.Contains(data, "=") || strings.ContainsAny(data, "\r\n\x00") {
				return nil, scanInvalid(flowID, "data", data)
			}
			argv = append(argv, "--data", data)
		case "dalfox.f6-waf-evasion-flow":
			argv = append(argv, "--waf-evasion")
		}
		if flowID != "dalfox.f2-raw-request-authenticated-flow" {
			if hdr, herr := scanHeaderOptional(flowID, attrs); herr != nil {
				return nil, herr
			} else if hdr != "" {
				argv = append(argv, "-H", hdr)
			}
		}
		return argv, nil
	}
	return nil, fmt.Errorf("unknown scan variant %q", flowID)
}
