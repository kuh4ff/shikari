package main

// Generic recon/scan output parser for multiflow batch-1
// (Lane C). The generic executor returns raw bytes; this
// parser turns them into payload signals + asset-store rows
// ONLY for facts that actually parse and are in scope:
//
//   - hostname lines / JSON host fields -> host.candidate
//     (a discovered name is NOT proof of liveness; host.live
//     is minted only when the record carries an HTTP status)
//   - URLs (plain lines, JSON url/input/matched-at fields)
//     -> endpoint.selected, plus js.bundle / surface.api /
//     endpoint.param:any / endpoint.param:id when the URL
//     shape itself proves them
//   - candidate records (JSON template-id/type/class/
//     severity, or a plain [severity] line with a URL)
//     -> candidate.found, plus endpoint.reflecting when the
//     class itself says xss/reflect
//
// Empty output is a clean ran-with-no-findings (the tool
// status/journal already carries degraded-empty judgement).
// A recognised no-result line is the same. Non-empty output
// with zero parseable facts, or facts that are ALL
// out-of-scope, returns a named degraded error so the job
// record says degraded instead of minting a fake signal.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"shikari/core"
	"shikari/core/multiflow"
	"shikari/discovery"
)

// multiflowParsedOutput is one generic job's parsed facts.
type multiflowParsedOutput struct {
	Signals    []multiflow.Signal
	Hosts      []discovery.HostAsset
	Endpoints  []discovery.Endpoint
	Candidates []discovery.CandidateAsset
}

const multiflowParseSignalCap = 200

var (
	multiflowURLRe      = regexp.MustCompile(`https?://[^\s"'<>\]\)]+`)
	multiflowHostnameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	multiflowSeverityRe = regexp.MustCompile(`(?i)\[(critical|high|medium|low|info)\]`)
)

var multiflowNoResultMarkers = []string{
	"no findings", "no results", "no vulnerabilities",
	"0 findings", "no matches", "no issues found",
	"nothing found",
}

type multiflowParseState struct {
	job      multiflow.Job
	scope    *core.Scope
	out      multiflowParsedOutput
	seen     map[string]bool
	facts    int // parseable facts before scope filter
	dropped  int // parseable facts dropped out-of-scope
	emptyOK  bool
	hostSeen map[string]bool
}

func (p *multiflowParseState) addSignal(kind, target, fingerprint string, attrs map[string]string) {
	if len(p.out.Signals) >= multiflowParseSignalCap {
		return
	}
	key := kind + "\x00" + target + "\x00" + fingerprint
	if p.seen[key] {
		return
	}
	p.seen[key] = true
	if attrs == nil {
		attrs = map[string]string{}
	}
	attrs["source_tool"] = p.job.Tool
	p.out.Signals = append(p.out.Signals, multiflow.Signal{
		Kind: kind, Target: target, Fingerprint: fingerprint, Attrs: attrs,
	})
}

func (p *multiflowParseState) addHost(host string, live bool) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" || !multiflowHostnameRe.MatchString(host) {
		return
	}
	p.facts++
	if p.scope == nil || !p.scope.HostAllowed(host) {
		p.dropped++
		return
	}
	p.addSignal("host.candidate", host,
		multiflow.Fingerprint(host, "candidate", p.job.Tool),
		map[string]string{"host": host})
	if live {
		p.addSignal("host.live", host,
			multiflow.Fingerprint(host, "live", p.job.Tool),
			map[string]string{"live": "true", "host": host})
		p.addSignal("host.resolved", host,
			multiflow.Fingerprint(host, "resolved", p.job.Tool),
			map[string]string{"host": host})
	}
	if !p.hostSeen[host] {
		p.hostSeen[host] = true
		p.out.Hosts = append(p.out.Hosts, discovery.HostAsset{
			Name: host, Live: live, InScope: true,
			Sources: []string{p.job.Tool},
		})
	} else if live {
		for i := range p.out.Hosts {
			if p.out.Hosts[i].Name == host {
				p.out.Hosts[i].Live = true
			}
		}
	}
}

func (p *multiflowParseState) addURL(raw string) {
	raw = strings.TrimRight(strings.TrimSpace(raw), ".,;")
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" ||
		(u.Scheme != "http" && u.Scheme != "https") {
		return
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	p.facts++
	if p.scope == nil || !p.scope.HostAllowed(host) {
		p.dropped++
		return
	}
	p.addHost(host, false)
	path := u.Path
	if path == "" {
		path = "/"
	}
	attrs := map[string]string{"url": capAttr(raw), "path": capAttr(path)}
	params := make([]string, 0, len(u.Query()))
	for k := range u.Query() {
		params = append(params, k)
	}
	sort.Strings(params)
	if len(params) > 0 {
		attrs["params"] = strings.Join(params, ",")
	}
	p.addSignal("endpoint.selected", host,
		multiflow.Fingerprint(host, raw), attrs)
	lp := strings.ToLower(path)
	if strings.HasSuffix(lp, ".js") {
		p.addSignal("js.bundle", host,
			multiflow.Fingerprint(host, "js", raw),
			map[string]string{"url": capAttr(raw)})
	}
	if strings.Contains(lp, "/api/") || strings.Contains(lp, "graphql") {
		p.addSignal("surface.api", host,
			multiflow.Fingerprint(host, "api", raw),
			map[string]string{"url": capAttr(raw), "path": capAttr(path)})
	}
	if len(params) > 0 {
		p.addSignal("endpoint.param:any", host,
			multiflow.Fingerprint(host, "param", raw),
			map[string]string{"url": capAttr(raw), "params": strings.Join(params, ",")})
		for _, param := range params {
			lparam := strings.ToLower(param)
			if lparam == "id" || lparam == "uid" || lparam == "uuid" ||
				strings.HasSuffix(lparam, "_id") || strings.HasSuffix(lparam, "-id") {
				p.addSignal("endpoint.param:id", host,
					multiflow.Fingerprint(host, "param-id", raw),
					map[string]string{"url": capAttr(raw), "params": strings.Join(params, ",")})
				break
			}
		}
	}
	kind := discovery.EndpointKind(path, "")
	p.out.Endpoints = append(p.out.Endpoints, discovery.Endpoint{
		Subdomain: host, Method: "GET", Path: path, URL: raw,
		Params: params, Source: p.job.Tool, Kind: kind,
	})
}

func (p *multiflowParseState) addCandidate(class, severity, rawURL, host string) {
	class = strings.ToLower(strings.TrimSpace(class))
	if class == "" {
		class = p.job.Tool
	}
	target := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if rawURL != "" {
		if u, err := url.Parse(rawURL); err == nil && u.Hostname() != "" {
			target = strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		}
	}
	if target == "" {
		target = strings.ToLower(strings.TrimSpace(p.job.Target))
		if u, err := url.Parse(target); err == nil && u.Hostname() != "" {
			target = strings.ToLower(u.Hostname())
		}
	}
	p.facts++
	if target == "" || p.scope == nil || !p.scope.HostAllowed(target) {
		p.dropped++
		return
	}
	value := rawURL
	if value == "" {
		value = target
	}
	attrs := map[string]string{
		"class": capAttr(class), "value": capAttr(value),
	}
	if severity != "" {
		attrs["severity"] = strings.ToLower(strings.TrimSpace(severity))
	}
	if rawURL != "" {
		attrs["url"] = capAttr(rawURL)
	}
	p.addSignal("candidate.found", target,
		multiflow.Fingerprint(target, class, value), attrs)
	if strings.Contains(class, "xss") || strings.Contains(class, "reflect") {
		p.addSignal("endpoint.reflecting", target,
			multiflow.Fingerprint(target, class, value),
			map[string]string{"class": capAttr(class), "value": capAttr(value)})
	}
	p.out.Candidates = append(p.out.Candidates, discovery.CandidateAsset{
		Class: class, Value: value, Host: target,
		Sources: []string{p.job.Tool}, InScope: true,
	})
}

func capAttr(v string) string {
	if len(v) > 300 {
		return v[:300]
	}
	return v
}

// jsonField reads a string-ish field from a decoded JSON
// object, trying the given key spellings (case-insensitive).
func jsonField(obj map[string]any, keys ...string) string {
	lower := map[string]any{}
	for k, v := range obj {
		lower[strings.ToLower(k)] = v
	}
	for _, k := range keys {
		v, ok := lower[strings.ToLower(k)]
		if !ok {
			continue
		}
		switch t := v.(type) {
		case string:
			if strings.TrimSpace(t) != "" {
				return strings.TrimSpace(t)
			}
		case float64:
			return strconv.FormatFloat(t, 'f', -1, 64)
		}
	}
	return ""
}

func (p *multiflowParseState) parseJSONLine(line string) bool {
	var obj map[string]any
	if err := json.Unmarshal([]byte(line), &obj); err != nil {
		return false
	}
	// Nested info block (nuclei shape) for severity/name.
	severity := jsonField(obj, "severity")
	class := jsonField(obj, "template-id", "template_id", "template", "type", "class", "check", "vuln")
	if info, ok := obj["info"].(map[string]any); ok {
		if severity == "" {
			severity = jsonField(info, "severity")
		}
		if class == "" {
			class = jsonField(info, "name")
		}
	}
	rawURL := jsonField(obj, "matched-at", "matched_at", "url", "input", "endpoint", "target-url")
	host := jsonField(obj, "host", "hostname", "domain", "subdomain")
	status := jsonField(obj, "status-code", "status_code", "statuscode", "status")
	live := false
	if code, err := strconv.Atoi(status); err == nil && code >= 100 && code < 600 {
		live = true
	}
	parsed := false
	if rawURL != "" && multiflowURLRe.MatchString(rawURL) {
		p.addURL(multiflowURLRe.FindString(rawURL))
		parsed = true
	}
	if host != "" {
		// host field may itself be a URL (httpx shape).
		if multiflowURLRe.MatchString(host) {
			p.addURL(multiflowURLRe.FindString(host))
			if live {
				if u, err := url.Parse(host); err == nil {
					p.addHost(u.Hostname(), true)
				}
			}
		} else {
			p.addHost(host, live)
		}
		parsed = true
	}
	if class != "" || severity != "" {
		p.addCandidate(class, severity, rawURL, host)
		parsed = true
	}
	return parsed
}

// multiflowParseToolOutput parses one generic job's raw
// output. See the file header for the honesty rules.
func multiflowParseToolOutput(job multiflow.Job, out []byte, s *core.Scope) (multiflowParsedOutput, error) {
	text := strings.TrimSpace(string(out))
	if text == "" {
		return multiflowParsedOutput{}, nil
	}
	p := &multiflowParseState{
		job: job, scope: s,
		seen: map[string]bool{}, hostSeen: map[string]bool{},
	}
	lines := strings.Split(text, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		for _, marker := range multiflowNoResultMarkers {
			if strings.Contains(lower, marker) {
				p.emptyOK = true
			}
		}
		if strings.HasPrefix(line, "{") && p.parseJSONLine(line) {
			continue
		}
		if urls := multiflowURLRe.FindAllString(line, -1); len(urls) > 0 {
			for _, u := range urls {
				p.addURL(u)
			}
			if sev := multiflowSeverityRe.FindStringSubmatch(line); sev != nil {
				p.addCandidate(job.Tool, sev[1], urls[0], "")
			}
			continue
		}
		if multiflowHostnameRe.MatchString(strings.ToLower(line)) {
			p.addHost(line, false)
			continue
		}
		// host:port plain line (naabu-style text, dnsx).
		if i := strings.LastIndex(line, ":"); i > 0 {
			if _, err := strconv.Atoi(line[i+1:]); err == nil &&
				multiflowHostnameRe.MatchString(strings.ToLower(line[:i])) {
				p.addHost(line[:i], false)
				continue
			}
		}
	}
	if p.facts == 0 {
		if p.emptyOK {
			return multiflowParsedOutput{}, nil
		}
		return multiflowParsedOutput{}, fmt.Errorf(
			"degraded:unparsed-output:%s:%dbytes:%dlines", job.Tool, len(out), len(lines))
	}
	if p.dropped >= p.facts {
		return multiflowParsedOutput{}, fmt.Errorf(
			"degraded:all-parsed-out-of-scope:%s:%d-facts", job.Tool, p.facts)
	}
	// Dedupe endpoint/candidate store rows the same way
	// signals were deduped (same URL from two lines is one
	// endpoint, not two).
	p.out.Endpoints = dedupeEndpoints(p.out.Endpoints)
	p.out.Candidates = dedupeCandidates(p.out.Candidates)
	return p.out, nil
}

func dedupeEndpoints(eps []discovery.Endpoint) []discovery.Endpoint {
	seen := map[string]bool{}
	out := eps[:0]
	for _, ep := range eps {
		key := ep.Subdomain + "\x00" + ep.URL
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, ep)
	}
	return out
}

func dedupeCandidates(cds []discovery.CandidateAsset) []discovery.CandidateAsset {
	seen := map[string]bool{}
	out := cds[:0]
	for _, cd := range cds {
		key := cd.Class + "\x00" + cd.Value + "\x00" + cd.Host
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, cd)
	}
	return out
}
