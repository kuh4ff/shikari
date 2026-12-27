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
// Chain lane (25 Dec 2026) -- one tool's output must become
// the next tool's signal in the SAME worklist run, not only
// after a checkpoint re-seed (and several facts never reached
// the store at all, so even the checkpoint chain was dead).
// The canonical recon chains and what this parser now mints
// for each, from the record shape that proves it:
//
//   subfinder host            -> host.candidate (dnsx gate)
//   dnsx a/aaaa/cname NOERROR -> host.resolved{cname,ips}
//                                (httpx live-fingerprint,
//                                 dnsx cname-takeover-map)
//   httpx url+status+tech     -> host.live{tech,title,status,
//                                knownfiles,redirect,pivot,url}
//                                + tech:<seeded> + surface.spa /
//                                host.interesting when proven
//                                (nuclei/ffuf tech shards, katana)
//   naabu host:port / JSON    -> port.open aggregate +
//                                web=nonstandard subset
//                                (nmap exact-port, httpx f2)
//   katana/gau URL            -> endpoint.selected{url,host,
//                                method,ranked,passive,recursive}
//                                + endpoint.param:any + url.corpus
//                                (arjun, ffuf recursion, gf/unfurl)
//   ffuf results[]            -> endpoint.selected +
//                                candidate:exposed-path
//   arjun {url:[params]}      -> endpoint.param:any{params}
//                                (nuclei DAST, ffuf param-fuzz)
//   nuclei template-id        -> candidate:template-match
//                                (nuclei f6 reconfirm)
//   dalfox data/poc           -> candidate:xss (dalfox dom-verify)
//
// Target identity matches the seed producers: endpoint and
// candidate signals target the URL, host signals target the
// hostname. Before this lane tool-output endpoint.selected
// targeted the bare host while the seed producer targeted
// the URL, so the same endpoint minted two different jobs
// and RequireKinds lookups split across both spellings.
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
	ports    map[string]map[int]bool    // host -> open tcp ports (naabu shape)
	spaChunk map[string]map[string]bool // host -> hashed SPA bundle paths (NEXT27)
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

func (p *multiflowParseState) inScope(host string) bool {
	return p.scope != nil && p.scope.HostAllowed(host)
}

// hostRow returns the store row for an in-scope host, creating
// it on first sight, so later records enrich the same row
// (tech/title/status/IPs/CNAME) instead of the checkpoint
// seed producers re-deriving from an empty shell.
func (p *multiflowParseState) hostRow(host string) *discovery.HostAsset {
	for i := range p.out.Hosts {
		if p.out.Hosts[i].Name == host {
			return &p.out.Hosts[i]
		}
	}
	p.out.Hosts = append(p.out.Hosts, discovery.HostAsset{
		Name: host, InScope: true, Sources: []string{p.job.Tool},
	})
	p.hostSeen[host] = true
	return &p.out.Hosts[len(p.out.Hosts)-1]
}

func (p *multiflowParseState) addHost(host string, live bool) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" || !multiflowHostnameRe.MatchString(host) {
		return
	}
	p.facts++
	if !p.inScope(host) {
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
	row := p.hostRow(host)
	if live {
		row.Live = true
	}
}

// addResolved mints host.resolved from a dnsx-shaped record:
// A/AAAA/CNAME answers under NOERROR (or no rcode) prove the
// name resolves; NXDOMAIN proves the opposite and mints
// nothing here (lane3 owns the dangling-CNAME verdict).
func (p *multiflowParseState) addResolved(host string, ips, cnames []string) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" || !multiflowHostnameRe.MatchString(host) {
		return
	}
	p.facts++
	if !p.inScope(host) {
		p.dropped++
		return
	}
	p.addHost(host, false)
	attrs := map[string]string{"host": host}
	if len(cnames) > 0 {
		sorted := append([]string(nil), cnames...)
		sort.Strings(sorted)
		attrs["cname"] = strings.Join(sorted, ",")
	}
	if len(ips) > 0 {
		attrs["ips"] = strconv.Itoa(len(ips))
		attrs["ip"] = ips[0]
	}
	// Same fingerprint shape as the seed producer
	// (host+resolved+cname+ips+live) so the same resolved
	// fact dedups across tool output and checkpoint seed.
	p.addSignal("host.resolved", host,
		multiflow.Fingerprint(host, "resolved", attrs["cname"], attrs["ips"], attrs["live"]),
		attrs)
	row := p.hostRow(host)
	row.IPs = mergeUnique(row.IPs, ips...)
	row.CNAME = mergeUnique(row.CNAME, cnames...)
}

func mergeUnique(in []string, add ...string) []string {
	seen := map[string]bool{}
	for _, s := range in {
		seen[s] = true
	}
	for _, s := range add {
		if s != "" && !seen[s] {
			seen[s] = true
			in = append(in, s)
		}
	}
	return in
}

// addLive mints the enriched host.live an httpx record proves:
// status is the liveness proof, tech/title/location ride as
// the attrs the scan/recon Match predicates read. Without
// these attrs the httpx -> nuclei-tech-shard / ffuf-precision
// / katana-known-files chain could never fire.
func (p *multiflowParseState) addLive(host, rawURL string, status int, tech []string, title, location string) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" || !multiflowHostnameRe.MatchString(host) || status < 100 || status >= 600 {
		return
	}
	p.facts++
	if !p.inScope(host) {
		p.dropped++
		return
	}
	p.addHost(host, false)
	attrs := map[string]string{
		"live": "true", "host": host, "status": strconv.Itoa(status),
	}
	if rawURL != "" {
		attrs["url"] = capAttr(rawURL)
		// Hunt-next4: origin rawURL se (scheme+port asal),
		// fabricated https://host nahi.
		if ru, err := url.Parse(rawURL); err == nil && ru.Host != "" {
			attrs["base_url"] = ru.Scheme + "://" + ru.Host
		} else {
			attrs["base_url"] = "https://" + host
		}
	}
	if len(tech) > 0 {
		lower := make([]string, 0, len(tech))
		for _, t := range tech {
			if t = strings.ToLower(strings.TrimSpace(t)); t != "" {
				lower = append(lower, t)
			}
		}
		sort.Strings(lower)
		attrs["tech"] = strings.Join(lower, ",")
		attrs["pivot"] = "true"
		for _, t := range lower {
			for _, kind := range lane3TechKinds(t) {
				p.addSignal(kind, host, multiflow.Fingerprint(host, kind),
					map[string]string{"tech": t, "host": host})
			}
			for _, spa := range multiflowSPATech {
				if strings.Contains(t, spa) {
					p.addSignal("surface.spa", host,
						multiflow.Fingerprint(host, "spa", t),
						map[string]string{"tech": t, "host": host})
				}
			}
		}
	}
	if title != "" {
		attrs["title"] = capAttr(title)
		lt := strings.ToLower(title)
		if strings.Contains(lt, "admin") || strings.Contains(lt, "login") {
			p.addSignal("host.interesting", host,
				multiflow.Fingerprint(host, "interesting", "title:"+strings.Fields(lt)[0]),
				map[string]string{"reason": "title:" + strings.Fields(lt)[0], "host": host})
		}
	}
	if status >= 300 && status < 400 {
		attrs["redirect"] = "true"
	}
	if location != "" {
		attrs["location"] = capAttr(location)
		if u, err := url.Parse(location); err == nil && u.Hostname() != "" &&
			!strings.EqualFold(u.Hostname(), host) {
			attrs["redirect"] = "true"
		}
	}
	if status == 200 {
		attrs["knownfiles"] = "true"
	}
	// surface.tls: an https URL with a real status proves a
	// TLS endpoint answered; http mints nothing (NEXT25).
	if ru, err := url.Parse(rawURL); err == nil &&
		strings.EqualFold(ru.Scheme, "https") && ru.Hostname() != "" {
		p.addSignal("surface.tls", host,
			multiflow.Fingerprint(host, "tls", "httpx-url"),
			map[string]string{"host": host, "via": "httpx-https-url"})
	}
	p.addSignal("host.live", host,
		multiflow.Fingerprint(host, "live", p.job.Tool, attrs["tech"], attrs["status"]),
		attrs)
	p.addSignal("host.resolved", host,
		multiflow.Fingerprint(host, "resolved", p.job.Tool),
		map[string]string{"host": host, "live": "true"})
	row := p.hostRow(host)
	row.Live = true
	row.Status = status
	if rawURL != "" && row.URL == "" {
		row.URL = rawURL
	}
	if title != "" && row.Title == "" {
		row.Title = title
	}
	row.Tech = mergeUnique(row.Tech, tech...)
}

// addPort records one open port (naabu text/JSON shape).
// Aggregate port.open signals are minted in finishPorts once
// the whole output is read: nmap exact-port and httpx f2
// consume a per-host port SET, not one job per port.
func (p *multiflowParseState) addPort(host string, port int, proto, service string) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" || !multiflowHostnameRe.MatchString(host) || port < 1 || port > 65535 {
		return
	}
	p.facts++
	if !p.inScope(host) {
		p.dropped++
		return
	}
	p.addHost(host, false)
	if proto == "" {
		proto = "tcp"
	}
	attrs := map[string]string{
		"scope": "port", "port": strconv.Itoa(port), "proto": proto, "host": host,
	}
	if service != "" {
		attrs["service"] = strings.ToLower(service)
	}
	p.addSignal("port.open", host,
		multiflow.Fingerprint(host, proto, strconv.Itoa(port)), attrs)
	if lane3TLSSurface(service, port) {
		p.addSignal("surface.tls", host,
			multiflow.Fingerprint(host, "tls", strings.ToLower(service), strconv.Itoa(port)),
			map[string]string{"host": host, "service": strings.ToLower(service),
				"port": strconv.Itoa(port), "via": "port-row"})
	}
	if lane3SMTPSurface(service) {
		p.addSignal("port.smtp", host,
			multiflow.Fingerprint(host, "smtp", strings.ToLower(service), strconv.Itoa(port)),
			map[string]string{"host": host, "service": strings.ToLower(service),
				"port": strconv.Itoa(port), "via": "port-row"})
	}
	if service != "" {
		p.addSignal("service.identified", host,
			multiflow.Fingerprint(host, proto, strconv.Itoa(port), strings.ToLower(service), ""),
			map[string]string{"service": strings.ToLower(service),
				"port": strconv.Itoa(port), "proto": proto, "host": host})
	}
	if proto == "tcp" {
		if p.ports == nil {
			p.ports = map[string]map[int]bool{}
		}
		if p.ports[host] == nil {
			p.ports[host] = map[int]bool{}
		}
		p.ports[host][port] = true
	}
}

func (p *multiflowParseState) finishPorts() {
	hosts := make([]string, 0, len(p.ports))
	for h := range p.ports {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, host := range hosts {
		var all, nonStd []int
		for port := range p.ports[host] {
			all = append(all, port)
			if !discovery.WebPortSet[port] {
				nonStd = append(nonStd, port)
			}
		}
		sort.Ints(all)
		csv := joinPorts(all)
		// Same fingerprint shape as seed/pilot aggregate.
		p.addSignal("port.open", host, multiflow.Fingerprint(host, csv),
			map[string]string{"scope": "host", "ports": csv, "proto": "tcp", "host": host})
		if len(nonStd) > 0 {
			sort.Ints(nonStd)
			ncsv := joinPorts(nonStd)
			// Same shape as the recon seed producer: this is
			// the exact signal httpx.f2 Match reads.
			p.addSignal("port.open", host,
				multiflow.Fingerprint(host, "nonstandard", ncsv),
				map[string]string{"scope": "host", "web": "nonstandard",
					"ports": ncsv, "proto": "tcp", "host": host})
		}
	}
}

func joinPorts(ports []int) string {
	parts := make([]string, len(ports))
	for i, port := range ports {
		parts[i] = strconv.Itoa(port)
	}
	return strings.Join(parts, ",")
}

// finishSPA mints surface.spa from >=2 distinct hashed
// bundle chunks on one host (NEXT27). One chunk alone or
// plain script files mint nothing (FP control); httpx tech
// fingerprint alone misses real SPAs (twin proof: tech
// was only the server banner).
func (p *multiflowParseState) finishSPA() {
	hosts := make([]string, 0, len(p.spaChunk))
	for h := range p.spaChunk {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, host := range hosts {
		if len(p.spaChunk[host]) >= 2 {
			p.addSignal("surface.spa", host,
				multiflow.Fingerprint(host, "spa-chunks", strconv.Itoa(len(p.spaChunk[host]))),
				map[string]string{"host": host, "via": "hashed-bundle-chunks",
					"chunks": strconv.Itoa(len(p.spaChunk[host]))})
		}
	}
}

func (p *multiflowParseState) addURL(raw string) { p.addURLMethod(raw, "GET", nil, nil) }

// spaChunkPath reports hashed SPA bundle evidence (NEXT27):
// /_next/static/ chunks, /assets/<name>-<hash>.js, chunk-*.js.
// A plain /assets/app.js or /js/jquery.min.js is NOT evidence:
// classic server-rendered sites ship those too (FP control).
func spaChunkPath(path string) bool {
	lp := strings.ToLower(path)
	if !strings.HasSuffix(lp, ".js") {
		return false
	}
	if strings.Contains(lp, "/_next/static/") {
		return true
	}
	base := lp[strings.LastIndex(lp, "/")+1:]
	if strings.HasPrefix(base, "chunk-") || strings.HasPrefix(base, "chunk.") {
		return true
	}
	if strings.Contains(lp, "/assets/") {
		stem := strings.TrimSuffix(base, ".js")
		if i := strings.LastIndex(stem, "-"); i >= 0 && len(stem)-i-1 >= 6 {
			return true
		}
		if i := strings.LastIndex(stem, "."); i >= 0 && len(stem)-i-1 >= 6 {
			return true
		}
	}
	return false
}

// wsPath reports a websocket route shape: /ws, /wss,
// /websocket or /socket.io as a path segment. /wsdl is not.
func wsPath(path string) bool {
	for _, seg := range strings.Split(strings.ToLower(path), "/") {
		switch seg {
		case "ws", "wss", "websocket", "socket.io":
			return true
		}
	}
	return false
}

// resolveRelative resolves a JS-miner relative route
// (/api/chat, ./chunk.js) against the job base. No base or
// a non-path value resolves to "" -- never fabricated.
func (p *multiflowParseState) resolveRelative(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.Contains(raw, "://") || strings.HasPrefix(raw, "//") {
		return ""
	}
	if !strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "./") {
		return ""
	}
	base := ""
	for _, cand := range []string{p.job.Attrs["base_url"], p.job.Attrs["url"], p.job.Target} {
		cand = strings.TrimSpace(cand)
		if u, err := url.Parse(cand); err == nil && u.Host != "" &&
			(u.Scheme == "http" || u.Scheme == "https") {
			base = u.Scheme + "://" + u.Host
			break
		}
	}
	if base == "" {
		return ""
	}
	if strings.HasPrefix(raw, "./") {
		raw = "/" + strings.TrimPrefix(raw, "./")
	}
	return base + raw
}

func (p *multiflowParseState) addURLMethod(raw, method string, queryParams, bodyParams []string) {
	raw = strings.TrimRight(strings.TrimSpace(raw), ".,;")
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" ||
		(u.Scheme != "http" && u.Scheme != "https") {
		return
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	p.facts++
	if !p.inScope(host) {
		p.dropped++
		return
	}
	p.addHost(host, false)
	path := u.Path
	if path == "" {
		path = "/"
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = "GET"
	}
	attrs := map[string]string{
		"url": capAttr(raw), "path": capAttr(path), "host": host,
		"method": method, "base_url": u.Scheme + "://" + u.Host,
	}
	params := make([]string, 0, len(u.Query()))
	for k := range u.Query() {
		params = append(params, k)
	}
	params = mergeUnique(params, queryParams...)
	sort.Strings(params)
	if len(params) > 0 {
		attrs["params"] = strings.Join(params, ",")
		attrs["param"] = params[0]
		attrs["ranked"] = "true" // a parameterised crawl hit is ranked evidence
	}
	if len(params) >= 8 {
		attrs["chunk"] = "large"
	}
	if strings.HasSuffix(path, "/") && len(strings.Trim(path, "/")) > 0 {
		attrs["recursive"] = "true"
	}
	switch p.job.Tool {
	case "gau", "waybackurls", "waymore", "commoncrawl", "urlfinder":
		attrs["passive"] = "true"
	}
	// Target = the URL, matching the seed producer, so the
	// same endpoint from crawl output and from inventory
	// dedups to one job instead of two.
	p.addSignal("endpoint.selected", raw,
		multiflow.Fingerprint(raw, method, strings.Join(params, ",")), attrs)
	if strings.EqualFold(u.Scheme, "https") {
		p.addSignal("surface.tls", host,
			multiflow.Fingerprint(host, "tls", "crawl-url"),
			map[string]string{"host": host, "via": "crawl-https-url"})
	}
	p.addSignal("url.corpus", host,
		multiflow.Fingerprint(host, "url", raw),
		map[string]string{"url": capAttr(raw), "host": host, "count": "1"})
	lp := strings.ToLower(path)
	if strings.HasSuffix(lp, ".js") {
		p.addSignal("js.bundle", host,
			multiflow.Fingerprint(host, "js", raw),
			map[string]string{"url": capAttr(raw), "host": host})
		if spaChunkPath(path) {
			if p.spaChunk == nil {
				p.spaChunk = map[string]map[string]bool{}
			}
			if p.spaChunk[host] == nil {
				p.spaChunk[host] = map[string]bool{}
			}
			p.spaChunk[host][lp] = true
		}
	}
	// NEXT27 profile surfaces, segment-exact (FP control:
	// /uploads-guide or /shared-assets mint nothing).
	for _, seg := range strings.Split(lp, "/") {
		switch seg {
		case "upload", "uploads":
			p.addSignal("surface.upload", raw,
				multiflow.Fingerprint(raw, "upload"),
				map[string]string{"url": capAttr(raw), "host": host, "method": method})
		case "share":
			p.addSignal("surface.share-link", raw,
				multiflow.Fingerprint(raw, "share-link"),
				map[string]string{"url": capAttr(raw), "host": host, "method": method})
		}
	}
	if wsPath(path) {
		p.addSignal("surface.websocket", raw,
			multiflow.Fingerprint(raw, "websocket"),
			map[string]string{"url": capAttr(raw), "host": host})
	}
	if strings.Contains(lp, "/api/") || strings.Contains(lp, "graphql") {
		apiAttrs := map[string]string{"url": capAttr(raw), "path": capAttr(path), "host": host}
		if strings.Contains(lp, "graphql") {
			p.addSignal("endpoint.graphql", raw,
				multiflow.Fingerprint(raw, "graphql"), apiAttrs)
		}
		p.addSignal("surface.api", raw,
			multiflow.Fingerprint(raw, "api"), apiAttrs)
	}
	if len(bodyParams) > 0 {
		bp := mergeUnique(nil, bodyParams...)
		sort.Strings(bp)
		p.addSignal("endpoint.param:any", raw,
			multiflow.Fingerprint(raw, "body-param", strings.Join(bp, ",")),
			map[string]string{"url": capAttr(raw), "host": host,
				"params": strings.Join(bp, ","), "param": bp[0],
				"method": method, "body": "json"})
	}
	if len(params) > 0 {
		p.addSignal("endpoint.param:any", raw,
			multiflow.Fingerprint(raw, "param", strings.Join(params, ",")),
			map[string]string{"url": capAttr(raw), "host": host,
				"params": strings.Join(params, ","), "param": params[0]})
		for _, param := range params {
			lparam := strings.ToLower(param)
			if lparam == "id" || lparam == "uid" || lparam == "uuid" ||
				strings.HasSuffix(lparam, "_id") || strings.HasSuffix(lparam, "-id") {
				p.addSignal("endpoint.param:id", raw,
					multiflow.Fingerprint(raw, "param-id", param),
					map[string]string{"url": capAttr(raw), "host": host, "param": param})
				break
			}
		}
	}
	kind := discovery.EndpointKind(path, "")
	proto := ""
	if wsPath(path) {
		proto = "websocket" // H11 hunter consumes Protocol (NEXT27)
		kind = "api"
	}
	p.out.Endpoints = append(p.out.Endpoints, discovery.Endpoint{
		Subdomain: host, Method: method, Path: path, URL: raw,
		Params: params, JSONFields: mergeUnique(nil, bodyParams...),
		Source: p.job.Tool, Kind: kind, Protocol: proto,
	})
}

// addParamSet mints endpoint.param:any from an arjun-shaped
// result: hidden params a prior tool actually found are the
// input nuclei DAST / ffuf param-fuzz / sqlmap-class flows
// trigger on. Before this, arjun output scraped to a bare
// endpoint.selected and the param names were lost.
func (p *multiflowParseState) addParamSet(rawURL string, params []string) {
	rawURL = strings.TrimSpace(rawURL)
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	clean := make([]string, 0, len(params))
	for _, param := range params {
		if param = strings.TrimSpace(param); param != "" {
			clean = append(clean, param)
		}
	}
	if len(clean) == 0 {
		return
	}
	sort.Strings(clean)
	p.facts++
	if !p.inScope(host) {
		p.dropped++
		return
	}
	p.addURL(rawURL)
	p.addSignal("endpoint.param:any", rawURL,
		multiflow.Fingerprint(rawURL, "param", strings.Join(clean, ",")),
		map[string]string{"url": capAttr(rawURL), "host": host,
			"params": strings.Join(clean, ","), "param": clean[0],
			"hidden": "true"})
	if param, ok := lane3IDParam(clean); ok {
		p.addSignal("endpoint.param:id", rawURL,
			multiflow.Fingerprint(rawURL, "param-id", param),
			map[string]string{"url": capAttr(rawURL), "host": host, "param": param})
	}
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
	if target == "" || !p.inScope(target) {
		p.dropped++
		return
	}
	value := rawURL
	if value == "" {
		value = target
	}
	attrs := map[string]string{
		"class": capAttr(class), "value": capAttr(value), "host": target,
	}
	if severity != "" {
		attrs["severity"] = strings.ToLower(strings.TrimSpace(severity))
	}
	if rawURL != "" {
		attrs["url"] = capAttr(rawURL)
	}
	// Candidate signals target the URL when one is known --
	// the seed producer's shape, and what dalfox.dom-verify /
	// nuclei.f6 argv builders consume.
	sigTarget := target
	if rawURL != "" {
		sigTarget = rawURL
	}
	p.addSignal("candidate.found", sigTarget,
		multiflow.Fingerprint(target, class, value), attrs)
	// The typed candidate kinds downstream variants actually
	// trigger on. candidate.found alone has no consumer.
	switch {
	case p.job.Tool == "nuclei" || strings.Contains(class, "template") ||
		strings.Contains(class, "cve"):
		tattrs := map[string]string{
			"class": capAttr(class), "value": capAttr(value), "host": target,
			"template": capAttr(class),
		}
		if rawURL != "" {
			tattrs["url"] = capAttr(rawURL)
		}
		if severity != "" {
			tattrs["severity"] = strings.ToLower(strings.TrimSpace(severity))
		}
		p.addSignal("candidate:template-match", sigTarget,
			multiflow.Fingerprint(target, "candidate:template-match", value), tattrs)
	case p.job.Tool == "dalfox" || p.job.Tool == "xsser" ||
		strings.Contains(class, "xss"):
		p.addSignal("candidate:xss", sigTarget,
			multiflow.Fingerprint(target, "candidate:xss", value), attrs)
	}
	if strings.Contains(class, "xss") || strings.Contains(class, "reflect") {
		rattrs := map[string]string{"class": capAttr(class), "value": capAttr(value), "host": target}
		if rawURL != "" {
			rattrs["url"] = capAttr(rawURL)
			if u, err := url.Parse(rawURL); err == nil && len(u.Query()) > 0 {
				names := make([]string, 0, len(u.Query()))
				for k := range u.Query() {
					names = append(names, k)
				}
				sort.Strings(names)
				rattrs["param"] = names[0]
				rattrs["params"] = strings.Join(names, ",")
			}
		}
		p.addSignal("endpoint.reflecting", sigTarget,
			multiflow.Fingerprint(target, class, value), rattrs)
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
	return p.parseJSONObject(obj)
}

func (p *multiflowParseState) parseJSONObject(obj map[string]any) bool {
	// ffuf results[] embedded in one object.
	if results, ok := obj["results"].([]any); ok {
		if len(results) == 0 {
			// Honest empty (ffuf calibrated SPA catch-all):
			// parsed, zero hits -- not degraded-unparsed.
			p.emptyOK = true
			return true
		}
		parsed := false
		for _, item := range results {
			row, ok := item.(map[string]any)
			if !ok {
				continue
			}
			rawURL := jsonField(row, "url")
			if rawURL == "" {
				continue
			}
			p.addURL(rawURL)
			status := jsonField(row, "status")
			attrs := map[string]string{"url": capAttr(rawURL), "status": status}
			if u, err := url.Parse(rawURL); err == nil {
				attrs["host"] = strings.ToLower(u.Hostname())
				if strings.HasSuffix(u.Path, "/") && len(strings.Trim(u.Path, "/")) > 0 {
					attrs["recursive"] = "true"
				}
			}
			p.addSignal("candidate:exposed-path", rawURL,
				multiflow.Fingerprint(attrs["host"], "candidate:exposed-path", rawURL), attrs)
			parsed = true
		}
		if parsed {
			return true
		}
	}
	// Katana jsonl shape (NEXT27 twin proof): endpoint and
	// method nest under request{}, status under response{}.
	// Top-level scrape lost method/status and regex-scraped
	// body URLs as endpoints.
	if req, ok := obj["request"].(map[string]any); ok {
		if ep := jsonField(req, "endpoint", "url"); ep != "" &&
			multiflowURLRe.MatchString(ep) {
			p.addURLMethod(multiflowURLRe.FindString(ep),
				jsonField(req, "method"), nil, nil)
			if resp, ok := obj["response"].(map[string]any); ok {
				if code, err := strconv.Atoi(jsonField(resp, "status_code", "status")); err == nil {
					if u, err := url.Parse(ep); err == nil && u.Hostname() != "" {
						p.addLive(u.Hostname(), ep, code, nil, "", "")
					}
				}
			}
			return true
		}
	}
	// JS-miner shape (jsluice, NEXT27 twin proof): relative
	// url + method + queryParams/bodyParams; "type" is the
	// extraction kind (fetch/stringLiteral), never a
	// candidate class. Relative routes resolve only
	// against the job base; unresolvable mints nothing.
	if _, hasQ := obj["queryParams"]; hasQ {
		if _, hasB := obj["bodyParams"]; hasB {
			raw := jsonField(obj, "url")
			abs := raw
			if !multiflowURLRe.MatchString(abs) {
				abs = p.resolveRelative(raw)
			}
			if abs == "" {
				// Parsed record, no resolvable route: honest
				// empty, not degraded-unparsed (NEXT27).
				p.emptyOK = true
				return true
			}
			p.addURLMethod(abs, jsonField(obj, "method"),
				jsonStringList(obj, "queryParams"),
				jsonStringList(obj, "bodyParams"))
			return true
		}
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
	rawURL := jsonField(obj, "matched-at", "matched_at", "url", "input", "endpoint", "target-url", "data", "poc")
	host := jsonField(obj, "host", "hostname", "domain", "subdomain")
	status := jsonField(obj, "status-code", "status_code", "statuscode", "status")
	live := false
	statusCode := 0
	if code, err := strconv.Atoi(status); err == nil && code >= 100 && code < 600 {
		live = true
		statusCode = code
	}
	parsed := false

	// dnsx shape: host + a/aaaa/cname + rcode status_code.
	ips := append(jsonStringList(obj, "a"), jsonStringList(obj, "aaaa")...)
	cnames := jsonStringList(obj, "cname")
	rcode := strings.ToUpper(jsonField(obj, "status_code", "rcode"))
	dnsHost := host
	if u, err := url.Parse(dnsHost); err == nil && u.Hostname() != "" {
		dnsHost = u.Hostname()
	}
	if dnsHost != "" && (len(ips) > 0 || len(cnames) > 0) && rcode != "NXDOMAIN" {
		p.addResolved(dnsHost, ips, cnames)
		parsed = true
	} else if dnsHost != "" && rcode == "NXDOMAIN" {
		// Parsed fact, negative verdict: candidate name only,
		// no host.resolved (lane3 mints the dangling signal).
		p.addHost(dnsHost, false)
		parsed = true
	}

	// naabu JSON shape: host + numeric port.
	if portStr := jsonField(obj, "port"); portStr != "" && host != "" {
		if port, err := strconv.Atoi(portStr); err == nil {
			p.addPort(host, port, jsonField(obj, "protocol", "proto"),
				jsonField(obj, "service"))
			parsed = true
		}
	}

	// httpx shape: url/input + numeric status + tech/title.
	// The host field is often the resolved IP, so the live
	// hostname comes from the URL or input, never the IP.
	if live {
		effHost := ""
		for _, cand := range []string{rawURL, jsonField(obj, "input"), host} {
			if u, err := url.Parse(cand); err == nil && u.Hostname() != "" {
				effHost = u.Hostname()
				break
			}
			if multiflowHostnameRe.MatchString(strings.ToLower(cand)) &&
				!isIPLiteral(cand) {
				effHost = cand
				break
			}
		}
		if effHost != "" {
			tech := jsonStringList(obj, "tech", "technologies")
			if ws := jsonField(obj, "webserver", "server"); ws != "" {
				tech = append(tech, ws)
			}
			p.addLive(effHost, rawURL, statusCode, tech,
				jsonField(obj, "title"), jsonField(obj, "location"))
			parsed = true
		}
	}

	if rawURL != "" && multiflowURLRe.MatchString(rawURL) {
		p.addURLMethod(multiflowURLRe.FindString(rawURL),
			jsonField(obj, "method"), nil, nil)
		parsed = true
	} else if rawURL != "" {
		if abs := p.resolveRelative(rawURL); abs != "" {
			p.addURLMethod(abs, jsonField(obj, "method"), nil, nil)
			parsed = true
		}
	}
	if host != "" && !live && len(ips) == 0 && len(cnames) == 0 {
		// host field may itself be a URL (httpx shape).
		if multiflowURLRe.MatchString(host) {
			p.addURL(multiflowURLRe.FindString(host))
		} else if !isIPLiteral(host) {
			p.addHost(host, false)
		}
		parsed = true
	}
	// arjun {url, params[]} / x8 {url, found_params[]} shape
	// (NEXT27: x8 param names were dropped, only the bare
	// URL survived regex scrape).
	params := jsonStringList(obj, "params")
	if len(params) == 0 {
		params = jsonStringList(obj, "found_params", "foundParams")
	}
	if len(params) > 0 && rawURL != "" {
		p.addParamSet(rawURL, params)
		parsed = true
	}
	if class != "" || severity != "" {
		p.addCandidate(class, severity, rawURL, host)
		parsed = true
	} else if p.job.Tool == "dalfox" && rawURL != "" {
		// dalfox JSON rows carry data/poc, no class field:
		// the row itself is the XSS candidate.
		p.addCandidate("xss", severity, rawURL, host)
		parsed = true
	}
	return parsed
}

func isIPLiteral(s string) bool {
	parts := strings.Split(strings.TrimSpace(s), ".")
	if len(parts) != 4 {
		return false
	}
	for _, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 || n > 255 {
			return false
		}
	}
	return true
}

// parseWholeDocument handles the multi-line / array JSON
// shapes line parsing cannot: ffuf pretty JSON, arjun
// {url: [params]} maps, dalfox result arrays. Returns true
// when the document was one of those shapes.
func (p *multiflowParseState) parseWholeDocument(text string) bool {
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, "[") {
		var arr []map[string]any
		if json.Unmarshal([]byte(trimmed), &arr) != nil {
			return false
		}
		parsed := false
		for _, obj := range arr {
			if p.parseJSONObject(obj) {
				parsed = true
			}
		}
		return parsed
	}
	if !strings.HasPrefix(trimmed, "{") {
		return false
	}
	var obj map[string]any
	if json.Unmarshal([]byte(trimmed), &obj) != nil {
		return false
	}
	if _, ok := obj["results"]; ok {
		return p.parseJSONObject(obj)
	}
	// arjun map: every key a URL, every value a param list.
	arjun := len(obj) > 0
	for k, v := range obj {
		if !multiflowURLRe.MatchString(k) {
			arjun = false
			break
		}
		if _, ok := v.([]any); !ok {
			arjun = false
			break
		}
	}
	if arjun {
		parsed := false
		urls := make([]string, 0, len(obj))
		for k := range obj {
			urls = append(urls, k)
		}
		sort.Strings(urls)
		for _, rawURL := range urls {
			var params []string
			for _, item := range obj[rawURL].([]any) {
				if s, ok := item.(string); ok {
					params = append(params, s)
				}
			}
			p.addParamSet(rawURL, params)
			parsed = true
		}
		return parsed
	}
	return false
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
	if !p.parseWholeDocument(text) {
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
			if strings.HasPrefix(line, "[") {
				var arr []map[string]any
				if json.Unmarshal([]byte(line), &arr) == nil {
					parsedArr := false
					for _, obj := range arr {
						if p.parseJSONObject(obj) {
							parsedArr = true
						}
					}
					if parsedArr {
						continue
					}
				}
			}
			// Plain relative route line (getJS twin proof:
			// /assets/index-<hash>.js) resolves vs job base;
			// without a base it stays unparsed, never guessed.
			if strings.HasPrefix(line, "/") && !strings.Contains(line, " ") {
				if abs := p.resolveRelative(line); abs != "" {
					p.addURL(abs)
					continue
				}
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
			// host:port plain line (naabu-style text, dnsx):
			// an open port, not just a candidate host.
			if i := strings.LastIndex(line, ":"); i > 0 {
				if port, err := strconv.Atoi(line[i+1:]); err == nil &&
					multiflowHostnameRe.MatchString(strings.ToLower(line[:i])) {
					p.addPort(line[:i], port, "tcp", "")
					continue
				}
			}
		}
	}
	p.finishPorts()
	p.finishSPA()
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
		key := ep.Subdomain + "\x00" + ep.Method + "\x00" + ep.URL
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
