package main

// Lane3 signal producers (multiflow-all, 22 Dec 2026): the
// seeded-flow precondition census found 68 distinct signal
// kinds; the pilot/recon/scan producers + generic tool-output
// parser cover 21 of them as payload signals. This file adds
// producers for the kinds that observed hunt facts can prove
// honestly, and names the rest conditional/missing instead of
// fabricating them:
//
//   - from hunt facts (multiflowLane3Signals): ip.resolved
//     (public IPs on in-scope store hosts only),
//     port.login-service, endpoint.param:id, endpoint.graphql,
//     endpoint.api-schema, tech:<seeded> (normalised),
//     tech.version-known (product+version service rows),
//     candidate:secret / candidate:sqli (normalised candidate
//     classes), cloud.bucket-candidate / surface.cloud-bucket
//     (bucket endpoints observed on the in-scope surface).
//   - from scope attestation (multiflowLane3ScopeSignals):
//     cidr.in-scope only when a scope entry literally parses
//     as a CIDR prefix; a hostname scope never mints a CIDR.
//   - from a validated staging manifest
//     (multiflowStagedSignals): file.staged:<kind> only for a
//     manifest entry whose file exists under <runDir>/staged/
//     and whose sha256 matches. No manifest, no signal: own
//     files on disk are never hunt surface by mere existence.
//   - from other tools' parsed output
//     (multiflowParseLane3Output): dns.cname-dangling only on
//     a dnsx NXDOMAIN-with-CNAME record or an explicit
//     takeover-tool vulnerable verdict for an in-scope host;
//     ip.dedicated only on a cdncheck non-CDN verdict for an
//     IP already observed on an in-scope host; candidate:
//     secret/sqli, tech:<seeded>, ip.resolved, endpoint.
//     graphql/api-schema from the record shapes that prove
//     them. A CNAME alone is never "dangling"; one host on an
//     IP alone is never "dedicated".
//
// In-scope only throughout: out-of-scope store rows, private/
// reserved IPs and unparseable records mint nothing.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"shikari/core"
	"shikari/core/multiflow"
	"shikari/discovery"
	"shikari/tools"
)

// multiflowLane3ProducerMissing names what stays unproduced
// even after this lane, with the exact proof each kind needs.
// Conditional producers (manifest / scope CIDR / tool-output
// verdict) are listed separately so the ledger never claims
// them as always-on.
var multiflowLane3ProducerMissing = []string{
	"signal-producer-conditional:port.changed (worklist-derived: aggregate port.open set differs from remembered set for the target; first set is baseline)",
	"signal-producer-conditional:run.degraded (worklist-derived: port-producer job Err or Result.Degraded; one recheck retry, never from the retry itself)",
	"signal-producer-conditional:file.staged:* (validated staged-manifest.json only)",
	"signal-producer-conditional:cidr.in-scope (scope entry must literally be a CIDR)",
	"signal-producer-conditional:dns.cname-dangling (dnsx NXDOMAIN+CNAME or takeover verdict parse only)",
	"signal-producer-conditional:ip.dedicated (cdncheck non-CDN verdict on an observed in-scope IP only)",
	"signal-producer-conditional:lang:python/lang:go (staged artefact member names / Go buildinfo marker only)",
	"signal-producer-conditional:surface.waf (WAF tool verdict or WAF tech fingerprint only; negative verdict mints 0)",
	"signal-producer-conditional:scope.wildcard/scope.multi-root (attested scope entries only; ledger hooks never receive the scope object)",
	"signal-producer-conditional:asn.known (asnmap verdict for an in-scope input only; private-use ASN mints 0)",
}

// seededTechKinds are the only tech:<name> kinds seeded flows
// require; normalisation maps observed fingerprint strings
// onto exactly these.
var seededTechKinds = map[string][]string{
	"wordpress": {"wordpress", "wp-content", "wp-includes"},
	"joomla":    {"joomla"},
	"iis":       {"iis", "microsoft-iis", "microsoft iis"},
	"nextjs":    {"nextjs", "next.js", "next js", "_next"},
	"gitlab":    {"gitlab"},
}

func lane3TechKinds(tech string) []string {
	lt := strings.ToLower(strings.TrimSpace(tech))
	if lt == "" {
		return nil
	}
	var out []string
	for kind, needles := range seededTechKinds {
		for _, n := range needles {
			if strings.Contains(lt, n) {
				out = append(out, "tech:"+kind)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// lane3TLSSurface reports whether an observed service row
// proves a TLS surface on the host: an https/ssl/tls service
// name on any port, or a well-known TLS port (443/8443/9443)
// open. A plain http service or an http URL never mints it --
// TLS tools (tlsx/sslscan/sslyze/testssl/openssl s_client)
// gated on surface.tls must not fire zabardasti on an
// HTTP-only target (NEXT25 orch lane). The probe itself still
// verifies the handshake; this signal is applicability, not a
// TLS verdict.
func lane3TLSSurface(service string, port int) bool {
	switch strings.ToLower(strings.TrimSpace(service)) {
	case "https", "ssl", "tls", "ssl/http", "https-alt":
		return true
	}
	switch port {
	case 443, 8443, 9443:
		return true
	}
	return false
}

// lane3SMTPSurface reports whether an observed service row
// proves an SMTP surface: the service NAME must say so
// (smtp/submission/smtps). A bare open 25/465/587 with no
// service identification mints nothing -- swaks waits for the
// nmap service row instead of guessing from the port number
// (false-positive control, NEXT25 orch lane).
func lane3SMTPSurface(service string) bool {
	switch strings.ToLower(strings.TrimSpace(service)) {
	case "smtp", "submission", "smtps", "smtp/submission":
		return true
	}
	return false
}

// lane3ProxySurface reports front-end proxy/CDN evidence
// (NEXT27, NEXT25 named smuggler gap): a CDN CNAME suffix or
// a CDN/WAF tech fingerprint. A plain origin banner
// (nginx/apache/python) mints nothing -- desync and
// CDN-narrowed port scans must not fire zabardasti on a
// direct origin (FP control).
func lane3ProxySurface(cnames, tech []string) (string, bool) {
	for _, cn := range cnames {
		lc := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cn), "."))
		for _, suf := range []string{".cloudfront.net", ".akamaized.net",
			".akamaiedge.net", ".fastly.net", ".azureedge.net",
			".cloudflare.net", ".incapdns.net", ".sucuri.net"} {
			if strings.HasSuffix(lc, suf) {
				return "cname:" + suf, true
			}
		}
	}
	for _, t := range tech {
		lt := strings.ToLower(strings.TrimSpace(t))
		for _, name := range []string{"cloudflare", "akamai", "cloudfront",
			"fastly", "incapsula", "imperva", "sucuri", "azure front door"} {
			if strings.Contains(lt, name) {
				return "tech:" + name, true
			}
		}
	}
	return "", false
}

func lane3IDParam(params []string) (string, bool) {
	for _, p := range params {
		lp := strings.ToLower(strings.TrimSpace(p))
		if lp == "id" || lp == "uid" || lp == "uuid" ||
			strings.HasSuffix(lp, "_id") || strings.HasSuffix(lp, "-id") {
			return p, true
		}
	}
	return "", false
}

func lane3GraphQLPath(path string) bool {
	lp := strings.ToLower(path)
	return strings.Contains(lp, "/graphql") || strings.HasSuffix(lp, "graphql")
}

func lane3APISchemaPath(path string) bool {
	lp := strings.ToLower(path)
	if i := strings.IndexAny(lp, "?#"); i >= 0 {
		lp = lp[:i]
	}
	for _, suf := range []string{
		"openapi.json", "openapi.yaml", "openapi.yml",
		"swagger.json", "swagger.yaml", "swagger.yml",
		"/api-docs", "/v2/api-docs", "/v3/api-docs",
		"api-docs.json", "/swagger-resources",
	} {
		if strings.HasSuffix(lp, suf) {
			return true
		}
	}
	return false
}

// lane3BucketOf reports whether a URL/host is a cloud bucket
// endpoint and returns the bucket identifier. Only the three
// provider shapes seeded bucket flows target are recognised.
func lane3BucketOf(raw string) (string, bool) {
	host := strings.ToLower(strings.TrimSpace(raw))
	if u, err := url.Parse(host); err == nil && u.Hostname() != "" {
		host = strings.ToLower(u.Hostname())
	}
	host = strings.TrimSuffix(host, ".")
	switch {
	case strings.HasSuffix(host, ".s3.amazonaws.com"):
		return strings.TrimSuffix(host, ".s3.amazonaws.com"), true
	case strings.HasSuffix(host, ".s3-website") || strings.Contains(host, ".s3-website-"):
		return host, true
	case host == "storage.googleapis.com":
		return host, true
	case strings.HasSuffix(host, ".storage.googleapis.com"):
		return strings.TrimSuffix(host, ".storage.googleapis.com"), true
	case strings.HasSuffix(host, ".blob.core.windows.net"):
		return strings.TrimSuffix(host, ".blob.core.windows.net"), true
	}
	return "", false
}

func lane3PublicIP(s string) (string, bool) {
	addr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(s), "[]"))
	if err != nil {
		return "", false
	}
	addr = addr.Unmap()
	if core.IsForbiddenIP(addr) {
		return "", false
	}
	return addr.String(), true
}

// multiflowLane3Signals derives the lane3 payload signals
// from hunt facts. Same trust shape as the other producers:
// in-scope store rows + the hunt's own inventory only.
func multiflowLane3Signals(f multiflowFacts) []multiflow.Signal {
	var sigs []multiflow.Signal
	seen := map[string]bool{}
	add := func(kind, target, fp string, attrs map[string]string) {
		key := kind + "\x00" + target + "\x00" + fp
		if seen[key] || target == "" {
			return
		}
		seen[key] = true
		sigs = append(sigs, multiflow.Signal{
			Kind: kind, Target: target, Fingerprint: fp, Attrs: attrs,
		})
	}
	target := strings.ToLower(strings.TrimSpace(f.Inv.Target))

	if f.Store != nil {
		for _, h := range f.Store.Hosts {
			if !h.InScope {
				continue
			}
			name := strings.ToLower(strings.TrimSpace(h.Name))
			if name == "" {
				continue
			}
			// ip.resolved: public IPs actually observed on
			// this in-scope host. Private/reserved answers
			// (internal-IP disclosure shape) never mint it:
			// reverse-lookup flows must not chase them.
			for _, ip := range h.IPs {
				if pub, ok := lane3PublicIP(ip); ok {
					add("ip.resolved", name,
						multiflow.Fingerprint(name, "ip", pub),
						map[string]string{"ip": pub, "host": name})
				}
			}
			// surface.tls: the host's own observed URL is
			// https -- a TLS endpoint answered on this host.
			if u, err := url.Parse(strings.TrimSpace(h.URL)); err == nil &&
				strings.EqualFold(u.Scheme, "https") && u.Hostname() != "" {
				add("surface.tls", name,
					multiflow.Fingerprint(name, "tls", "host-url"),
					map[string]string{"host": name, "via": "host-url-https"})
			}
			if via, ok := lane3ProxySurface(h.CNAME, h.Tech); ok {
				add("surface.proxy", name,
					multiflow.Fingerprint(name, "proxy", via),
					map[string]string{"host": name, "via": via})
			}
			for _, tech := range h.Tech {
				for _, kind := range lane3TechKinds(tech) {
					add(kind, name,
						multiflow.Fingerprint(name, kind),
						map[string]string{"tech": strings.ToLower(strings.TrimSpace(tech)), "host": name})
				}
				// NEXT29 tech.known: any named fingerprint
				// is stack evidence for extension/plugin/
				// tech-shard flows; placeholders mint 0.
				if known, ok := lane29TechKnown(tech); ok {
					add("tech.known", name,
						multiflow.Fingerprint(name, "tech.known", known),
						map[string]string{"tech": known, "host": name})
				}
			}
			if via, ok := lane29WAFSurface(h.Tech); ok {
				add("surface.waf", name,
					multiflow.Fingerprint(name, "waf", via),
					map[string]string{"host": name, "via": via})
			}
			// Bucket endpoint observed as this host's CNAME:
			// provenance is the in-scope host, target is the
			// bucket the flows check.
			for _, cn := range h.CNAME {
				if bucket, ok := lane3BucketOf(cn); ok {
					attrs := map[string]string{
						"bucket": bucket, "via_host": name,
						"cname": strings.ToLower(strings.TrimSpace(cn)),
					}
					add("cloud.bucket-candidate", bucket,
						multiflow.Fingerprint(bucket, "via", name), attrs)
					add("surface.cloud-bucket", bucket,
						multiflow.Fingerprint(bucket, "via", name), attrs)
				}
			}
			if bucket, ok := lane3BucketOf(name); ok {
				attrs := map[string]string{"bucket": bucket, "via_host": name}
				add("cloud.bucket-candidate", bucket,
					multiflow.Fingerprint(bucket, "host", name), attrs)
				add("surface.cloud-bucket", bucket,
					multiflow.Fingerprint(bucket, "host", name), attrs)
			}
		}
		for _, sv := range f.Store.Services {
			if !sv.InScope {
				continue
			}
			host := strings.ToLower(strings.TrimSpace(sv.Host))
			svc := strings.ToLower(strings.TrimSpace(sv.Service))
			if host == "" {
				continue
			}
			if lane3TLSSurface(svc, sv.Port) {
				add("surface.tls", host,
					multiflow.Fingerprint(host, "tls", svc, strconv.Itoa(sv.Port)),
					map[string]string{
						"service": svc, "port": strconv.Itoa(sv.Port),
						"host": host, "via": "service-row",
					})
			}
			if lane3SMTPSurface(svc) {
				add("port.smtp", host,
					multiflow.Fingerprint(host, "smtp", svc, strconv.Itoa(sv.Port)),
					map[string]string{
						"service": svc, "port": strconv.Itoa(sv.Port),
						"host": host, "via": "service-row",
					})
			}
			if multiflowLoginServices[svc] {
				add("port.login-service", host,
					multiflow.Fingerprint(host, "login", svc, strconv.Itoa(sv.Port)),
					map[string]string{
						"service": svc, "port": strconv.Itoa(sv.Port),
						"host": host,
					})
			}
			// tech.version-known: product AND version both
			// observed on the service row; a bare product
			// name is not a version fact.
			if strings.TrimSpace(sv.Product) != "" && strings.TrimSpace(sv.Version) != "" {
				add("tech.version-known", host,
					multiflow.Fingerprint(host, "version", sv.Product, sv.Version, strconv.Itoa(sv.Port)),
					map[string]string{
						"product": sv.Product, "version": sv.Version,
						"service": svc, "port": strconv.Itoa(sv.Port),
						"host": host,
					})
			}
		}
		for _, cd := range f.Store.Candidates {
			if !cd.InScope {
				continue
			}
			class := strings.ToLower(strings.TrimSpace(cd.Class))
			src := strings.ToLower(strings.Join(cd.Sources, ","))
			host := strings.ToLower(strings.TrimSpace(cd.Host))
			if host == "" {
				host = target
			}
			candTarget := host
			if u, err := url.Parse(strings.TrimSpace(cd.Value)); err == nil &&
				(u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
				candTarget = cd.Value
				host = strings.ToLower(u.Hostname())
			}
			if candTarget == "" {
				continue
			}
			attrs := map[string]string{
				"class": class, "value": cd.Value, "host": host,
			}
			// Same fingerprint shape as the scan producer's
			// candidate:xss/template-match, so a candidate
			// both producers see dedups to one job input.
			switch {
			case strings.Contains(class, "secret") ||
				strings.Contains(src, "gitleaks") ||
				strings.Contains(src, "trufflehog"):
				add("candidate:secret", candTarget,
					multiflow.Fingerprint(host, "candidate:secret", cd.Value), attrs)
			case strings.Contains(class, "sqli") ||
				strings.Contains(class, "sql-injection") ||
				strings.Contains(class, "sql_injection"):
				add("candidate:sqli", candTarget,
					multiflow.Fingerprint(host, "candidate:sqli", cd.Value), attrs)
			}
			if bucket, ok := lane3BucketOf(cd.Value); ok {
				battrs := map[string]string{
					"bucket": bucket, "via_host": host, "class": class,
				}
				add("cloud.bucket-candidate", bucket,
					multiflow.Fingerprint(bucket, "candidate", cd.Value), battrs)
				add("surface.cloud-bucket", bucket,
					multiflow.Fingerprint(bucket, "candidate", cd.Value), battrs)
			}
		}
	}

	// Inventory endpoints: param:id / graphql / api-schema /
	// bucket URLs, from observed rows only.
	endpoints := f.Inv.Endpoints
	if len(endpoints) == 0 && f.Store != nil {
		endpoints = f.Store.Endpoints
	}
	for _, ep := range endpoints {
		u, host := multiflowScanEndpointURL(ep, target)
		if u == "" {
			continue
		}
		path := ep.Path
		if parsed, err := url.Parse(u); err == nil && parsed.Path != "" {
			path = parsed.Path
		}
		if p, ok := lane3IDParam(append(append([]string{}, ep.Params...), ep.JSONFields...)); ok {
			add("endpoint.param:id", u,
				multiflow.Fingerprint(u, "param-id", p),
				map[string]string{"url": u, "host": host, "param": p})
		}
		if strings.EqualFold(ep.Protocol, "graphql") || lane3GraphQLPath(path) {
			add("endpoint.graphql", u,
				multiflow.Fingerprint(u, "graphql"),
				map[string]string{"url": u, "host": host, "method": multiflowScanMethod(ep)})
		}
		if lane3APISchemaPath(path) {
			add("endpoint.api-schema", u,
				multiflow.Fingerprint(u, "api-schema"),
				map[string]string{"url": u, "host": host, "schema_url": u})
		}
		// ep.URL only: the constructed endpoint URL defaults
		// to https://host/path, which is NOT TLS evidence.
		if parsed, err := url.Parse(strings.TrimSpace(ep.URL)); err == nil &&
			strings.EqualFold(parsed.Scheme, "https") && host != "" {
			add("surface.tls", host,
				multiflow.Fingerprint(host, "tls", "endpoint-url"),
				map[string]string{"host": host, "via": "endpoint-url-https"})
		}
		if bucket, ok := lane3BucketOf(u); ok {
			attrs := map[string]string{"bucket": bucket, "via_host": host, "url": u}
			add("cloud.bucket-candidate", bucket,
				multiflow.Fingerprint(bucket, "endpoint", u), attrs)
			add("surface.cloud-bucket", bucket,
				multiflow.Fingerprint(bucket, "endpoint", u), attrs)
		}
	}
	// NEXT30 store facts: dns.subzone / host.redirect /
	// host.candidate:permutation (multiflow_signals_next30.go).
	sigs = append(sigs, lane30StoreSignals(f)...)
	// NEXT31 estate-shape facts: host.resolved:multi /
	// host.live:multi (multiflow_signals_next31.go).
	sigs = append(sigs, lane31StoreSignals(f)...)
	sort.Slice(sigs, func(i, j int) bool {
		if sigs[i].Kind != sigs[j].Kind {
			return sigs[i].Kind < sigs[j].Kind
		}
		if sigs[i].Target != sigs[j].Target {
			return sigs[i].Target < sigs[j].Target
		}
		return sigs[i].Fingerprint < sigs[j].Fingerprint
	})
	return sigs
}

// multiflowLane3ScopeSignals mints cidr.in-scope only from a
// scope entry that literally parses as a CIDR prefix and is
// not private/reserved space. A wildcard/hostname scope is
// not a CIDR fact and mints no cidr.in-scope; NEXT30 scope
// shape facts (scope.wildcard / scope.multi-root) are
// appended from the same attested entries.
func multiflowLane3ScopeSignals(s *core.Scope) []multiflow.Signal {
	if s == nil {
		return nil
	}
	var sigs []multiflow.Signal
	seen := map[string]bool{}
	for _, entry := range s.InScope {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(entry))
		if err != nil {
			continue
		}
		prefix = prefix.Masked()
		if core.IsForbiddenIP(prefix.Addr()) || seen[prefix.String()] {
			continue
		}
		seen[prefix.String()] = true
		sigs = append(sigs, multiflow.Signal{
			Kind:        "cidr.in-scope",
			Target:      prefix.String(),
			Fingerprint: multiflow.Fingerprint("cidr", prefix.String()),
			Attrs:       map[string]string{"cidr": prefix.String()},
		})
	}
	sigs = append(sigs, lane30ScopeShapeSignals(s)...)
	return sigs
}

// stagedManifestEntry is one attested staged artefact. The
// manifest is the provenance: who staged it and why is the
// attestor's claim, recorded verbatim in attrs; the producer
// verifies only existence + hash + containment, never that
// the artefact is in scope to test (gate/approve decides).
type stagedManifestEntry struct {
	Kind   string `json:"kind"`   // seeded suffix: repo|apk|pcap|...
	Path   string `json:"path"`   // relative to <runDir>/staged/
	SHA256 string `json:"sha256"` // required, must match file bytes
	Source string `json:"source"` // provenance note, recorded
}

// multiflowStagedSignals reads <runDir>/staged-manifest.json
// and mints file.staged:<kind> per validated entry. Invalid
// entries (unknown kind, traversal, missing file, hash
// mismatch) mint nothing and are named in the returned
// problems list; a missing manifest is not a problem, it is
// the normal no-staging state.
func multiflowStagedSignals(runDir string) ([]multiflow.Signal, []string) {
	if runDir == "" {
		return nil, nil
	}
	data, err := os.ReadFile(filepath.Join(runDir, "staged-manifest.json"))
	if err != nil {
		return nil, nil
	}
	var entries []stagedManifestEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, []string{"staged-manifest-unparseable:" + err.Error()}
	}
	seeded := map[string]bool{}
	for _, set := range tools.SeedFlowRegistry().Sets {
		for _, fl := range set.Flows {
			for _, sig := range fl.Preconditions.Signals {
				if strings.HasPrefix(sig, "file.staged:") {
					seeded[strings.TrimPrefix(sig, "file.staged:")] = true
				}
			}
		}
	}
	stagedRoot := filepath.Join(runDir, "staged")
	var sigs []multiflow.Signal
	var problems []string
	seen := map[string]bool{}
	for _, e := range entries {
		kind := strings.ToLower(strings.TrimSpace(e.Kind))
		// Chain lane 2: arjun-import is the one tuned-flow
		// staging kind (arjun.f3-import-mode Match import_file);
		// it mints endpoint.selected below, not file.staged.
		if !seeded[kind] && kind != "arjun-import" {
			problems = append(problems, "staged-kind-not-seeded:"+kind)
			continue
		}
		rel := filepath.Clean(strings.TrimSpace(e.Path))
		if rel == "." || filepath.IsAbs(rel) ||
			strings.HasPrefix(rel, ".."+string(filepath.Separator)) || rel == ".." {
			problems = append(problems, "staged-path-escapes:"+e.Path)
			continue
		}
		full := filepath.Join(stagedRoot, rel)
		raw, err := os.ReadFile(full)
		if err != nil {
			problems = append(problems, "staged-file-missing:"+rel)
			continue
		}
		sum := sha256.Sum256(raw)
		digest := hex.EncodeToString(sum[:])
		if !strings.EqualFold(strings.TrimSpace(e.SHA256), digest) {
			problems = append(problems, "staged-hash-mismatch:"+rel)
			continue
		}
		key := kind + "\x00" + digest
		if seen[key] {
			continue
		}
		seen[key] = true
		if kind == "arjun-import" {
			// Import file = one URL per line (arjun -i shape).
			// Producer validates URL shape + count only; the
			// execution guard re-checks every host in scope
			// before launch (multiflowImportGuard).
			var first string
			count := 0
			valid := true
			for _, line := range strings.Split(string(raw), "\n") {
				line = strings.TrimSpace(line)
				if line == "" {
					continue
				}
				count++
				u, uerr := url.Parse(line)
				if uerr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
					valid = false
					break
				}
				if first == "" {
					first = line
				}
			}
			if !valid || count == 0 || count > 500 {
				problems = append(problems, "staged-arjun-import-invalid:"+rel)
				continue
			}
			sigs = append(sigs, multiflow.Signal{
				Kind:        "endpoint.selected",
				Target:      first,
				Fingerprint: multiflow.Fingerprint("arjun-import", digest),
				Attrs: map[string]string{
					"url": first, "import_file": full,
					"import_count": strconv.Itoa(count),
					"sha256":       digest, "source": e.Source,
				},
			})
			continue
		}
		sigs = append(sigs, multiflow.Signal{
			Kind:        "file.staged:" + kind,
			Target:      rel,
			Fingerprint: multiflow.Fingerprint("staged", kind, digest),
			Attrs: map[string]string{
				"path": rel, "sha256": digest,
				"source": e.Source, "bytes": strconv.Itoa(len(raw)),
			},
		})
		// NEXT29 language sub-gate: lang:python/lang:go
		// only from the artefact's own member names /
		// Go buildinfo marker (lane29StagedLangs FP
		// controls), never from manifest prose.
		for lang, evidence := range lane29StagedLangs(kind, rel, raw) {
			sigs = append(sigs, multiflow.Signal{
				Kind:        "lang:" + lang,
				Target:      rel,
				Fingerprint: multiflow.Fingerprint("staged-lang", lang, digest),
				Attrs: map[string]string{
					"path": rel, "sha256": digest,
					"evidence": evidence, "source": e.Source,
				},
			})
		}
	}
	return sigs, problems
}

// multiflowParseLane3Output parses another tool's output for
// the lane3 kinds the generic parser does not mint. Every
// signal needs the record shape that proves it and an
// in-scope host (or, for ip.dedicated, an IP already
// observed on an in-scope host, passed in knownIPs).
// Unparseable lines mint nothing; this parser never errors:
// the generic parser owns the degraded-output verdict.
func multiflowParseLane3Output(job multiflow.Job, out []byte, s *core.Scope, knownIPs map[string]bool) []multiflow.Signal {
	var sigs []multiflow.Signal
	seen := map[string]bool{}
	add := func(kind, target, fp string, attrs map[string]string) {
		key := kind + "\x00" + target + "\x00" + fp
		if seen[key] || target == "" {
			return
		}
		seen[key] = true
		if attrs == nil {
			attrs = map[string]string{}
		}
		attrs["source_tool"] = job.Tool
		sigs = append(sigs, multiflow.Signal{
			Kind: kind, Target: target, Fingerprint: fp, Attrs: attrs,
		})
	}
	inScope := func(host string) bool {
		return s != nil && s.HostAllowed(host)
	}

	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)

		// Takeover-tool verdict lines (subjack/subzy/SubOver
		// text shape): an explicit vulnerable/dangling word
		// AND an in-scope hostname on the same line. A bare
		// hostname or a "not vulnerable" line mints nothing.
		if !strings.HasPrefix(line, "{") {
			if (strings.Contains(lower, "vulnerable") ||
				strings.Contains(lower, "dangling")) &&
				!strings.Contains(lower, "not vulnerable") &&
				!strings.Contains(lower, "not dangling") {
				for _, field := range strings.FieldsFunc(lower, func(r rune) bool {
					return r == ' ' || r == '\t' || r == '[' || r == ']' ||
						r == '(' || r == ')' || r == ':' || r == ','
				}) {
					host := strings.TrimSuffix(field, ".")
					if multiflowHostnameRe.MatchString(host) && inScope(host) {
						add("dns.cname-dangling", host,
							multiflow.Fingerprint(host, "dangling", job.Tool),
							map[string]string{"host": host, "verdict": "tool-reported"})
					}
				}
			}
			// URL lines proving graphql/api-schema/bucket.
			for _, raw := range multiflowURLRe.FindAllString(line, -1) {
				u, err := url.Parse(raw)
				if err != nil || u.Hostname() == "" {
					continue
				}
				host := strings.ToLower(u.Hostname())
				if bucket, ok := lane3BucketOf(raw); ok {
					// Bucket provenance still needs the job
					// target in scope: the tool was pointed
					// at in-scope surface.
					if inScope(strings.ToLower(strings.TrimSpace(job.Target))) ||
						inScope(host) {
						attrs := map[string]string{"bucket": bucket, "url": capAttr(raw)}
						add("cloud.bucket-candidate", bucket,
							multiflow.Fingerprint(bucket, "tool-output", raw), attrs)
						add("surface.cloud-bucket", bucket,
							multiflow.Fingerprint(bucket, "tool-output", raw), attrs)
					}
					continue
				}
				if !inScope(host) {
					continue
				}
				if lane3GraphQLPath(u.Path) {
					add("endpoint.graphql", raw,
						multiflow.Fingerprint(raw, "graphql"),
						map[string]string{"url": capAttr(raw), "host": host})
				}
				if lane3APISchemaPath(u.Path) {
					add("endpoint.api-schema", raw,
						multiflow.Fingerprint(raw, "api-schema"),
						map[string]string{"url": capAttr(raw), "host": host, "schema_url": capAttr(raw)})
				}
			}
			continue
		}

		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			continue
		}
		host := strings.ToLower(jsonField(obj, "host", "hostname", "domain", "subdomain"))
		if u, err := url.Parse(host); err == nil && u.Hostname() != "" {
			host = strings.ToLower(u.Hostname())
		}
		rawURL := jsonField(obj, "matched-at", "matched_at", "url", "input", "endpoint")
		urlHost := ""
		if u, err := url.Parse(rawURL); err == nil {
			urlHost = strings.ToLower(u.Hostname())
		}
		// httpx puts the resolved IP in host and the name in
		// url/input: an IP host must not shadow the hostname,
		// or every tech:/candidate signal below dies on the
		// scope check (chain lane audit, 25 Dec 2026).
		effHost := host
		if effHost == "" || isIPLiteral(effHost) {
			if urlHost != "" {
				effHost = urlHost
			}
		}

		// dnsx shape: host + a[]/cname[] + status_code.
		// NXDOMAIN with a CNAME present is the dangling
		// proof; NOERROR with A records is ip.resolved.
		// NEXT129 real-shape differential: dnsx emits a
		// dangling CNAME as NOERROR + cname[] + no a[]/aaaa[]
		// (the NXDOMAIN answer produces no JSON line at
		// all, lab-proven against twin DNS), so the old
		// NXDOMAIN-only condition could never mint from
		// dnsx. On flows whose argv asks A+AAAA+CNAME
		// (resolve-gate, cname-takeover-map), CNAME with
		// no address record is the dangling shape; a
		// CNAME with an address stays clean control.
		status := strings.ToUpper(jsonField(obj, "status_code", "status-code", "rcode"))
		cnames := jsonStringList(obj, "cname")
		arecs := jsonStringList(obj, "a")
		aaaarecs := jsonStringList(obj, "aaaa")
		dnsxAddrFlow := job.Tool == "dnsx" &&
			(job.FlowID == "dnsx.resolve-gate" || job.FlowID == "dnsx.cname-takeover-map")
		if effHost != "" && inScope(effHost) && (len(cnames) > 0 || len(arecs) > 0 || status != "") {
			if len(cnames) > 0 && (status == "NXDOMAIN" ||
				(dnsxAddrFlow && status == "NOERROR" && len(arecs) == 0 && len(aaaarecs) == 0)) {
				add("dns.cname-dangling", effHost,
					multiflow.Fingerprint(effHost, "dangling", strings.Join(cnames, ",")),
					map[string]string{
						"host": effHost, "cname": strings.Join(cnames, ","),
						"rcode": status,
					})
			}
			if status == "" || status == "NOERROR" {
				for _, ip := range arecs {
					if pub, ok := lane3PublicIP(ip); ok {
						add("ip.resolved", effHost,
							multiflow.Fingerprint(effHost, "ip", pub),
							map[string]string{"ip": pub, "host": effHost})
					}
				}
			}
		}

		// cdncheck shape: ip + cdn verdict. Dedicated needs
		// cdn==false explicitly AND the IP already observed
		// on an in-scope host; a lone IP verdict mints
		// nothing.
		if ipRaw := jsonField(obj, "ip"); ipRaw != "" {
			if cdnVal, present := obj["cdn"]; present {
				if isCDN, isBool := cdnVal.(bool); isBool && !isCDN {
					if pub, ok := lane3PublicIP(ipRaw); ok && knownIPs[pub] {
						add("ip.dedicated", pub,
							multiflow.Fingerprint(pub, "dedicated", job.Tool),
							map[string]string{"ip": pub, "cdn": "false"})
					}
				}
			}
		}

		// httpx shape: tech[] / webserver fingerprint.
		if effHost != "" && inScope(effHost) {
			techs := jsonStringList(obj, "tech", "technologies")
			if ws := jsonField(obj, "webserver", "server"); ws != "" {
				techs = append(techs, ws)
			}
			for _, tech := range techs {
				for _, kind := range lane3TechKinds(tech) {
					add(kind, effHost,
						multiflow.Fingerprint(effHost, kind),
						map[string]string{"tech": strings.ToLower(tech), "host": effHost})
				}
				if known, ok := lane29TechKnown(tech); ok {
					add("tech.known", effHost,
						multiflow.Fingerprint(effHost, "tech.known", known),
						map[string]string{"tech": known, "host": effHost})
				}
			}
		}

		// Candidate shapes: gitleaks/trufflehog (secret),
		// nuclei template-id / class naming sqli.
		class := strings.ToLower(jsonField(obj, "template-id", "template_id", "type", "class", "check", "detector", "ruleid", "rule-id"))
		if effHost != "" && inScope(effHost) && class != "" {
			value := rawURL
			if value == "" {
				value = effHost
			}
			attrs := map[string]string{"class": capAttr(class), "value": capAttr(value), "host": effHost}
			if rawURL != "" {
				attrs["url"] = capAttr(rawURL)
			}
			switch {
			case strings.Contains(class, "secret") ||
				job.Tool == "gitleaks" || job.Tool == "trufflehog":
				// A gitleaks/trufflehog record IS a secret
				// candidate; the secret value itself is
				// never copied into attrs.
				add("candidate:secret", value,
					multiflow.Fingerprint(effHost, "candidate:secret", value), attrs)
			case strings.Contains(class, "sqli") ||
				strings.Contains(class, "sql-injection"):
				add("candidate:sqli", value,
					multiflow.Fingerprint(effHost, "candidate:sqli", value), attrs)
			}
		}
	}
	// NEXT29: WAF/CDN/LB verdict chain into surface.waf +
	// surface.proxy (smuggler/lbd/waf deep flows).
	sigs = append(sigs, lane29ParseVerdictOutput(job, out, s)...)
	// NEXT30: asnmap verdict into asn.known (asnmap.f2 gate).
	sigs = append(sigs, lane30ParseASNOutput(job, out, s)...)
	return sigs
}

func jsonStringList(obj map[string]any, keys ...string) []string {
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
				return []string{strings.TrimSpace(t)}
			}
		case []any:
			var out []string
			for _, item := range t {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					out = append(out, strings.TrimSpace(s))
				}
			}
			if len(out) > 0 {
				return out
			}
		}
	}
	return nil
}

// lane3KnownIPs collects public IPs observed on in-scope
// store hosts: the attestation set ip.dedicated requires.
func lane3KnownIPs(store *discovery.AssetStore) map[string]bool {
	out := map[string]bool{}
	if store == nil {
		return out
	}
	for _, h := range store.Hosts {
		if !h.InScope {
			continue
		}
		for _, ip := range h.IPs {
			if pub, ok := lane3PublicIP(ip); ok {
				out[pub] = true
			}
		}
	}
	return out
}

// SignalProducerRow is one census row: a distinct seeded
// precondition kind, how many distinct seeded flows require
// it, and which producers can mint it.
type SignalProducerRow struct {
	Kind      string
	Flows     int
	Producers []string // seed-payload|toolparse|legacy|lane3|lane3-conditional
}

// multiflowSignalCensus classifies every distinct seeded
// precondition kind. The producer table below is the audit
// result; the census test fails if a seeded kind appears
// that no row classifies, so a new seed kind can never
// silently become a forever-skipped flow.
func multiflowSignalCensus() []SignalProducerRow {
	producers := map[string][]string{
		// Existing payload producers (pilot/recon/scan seed
		// producers, generic tool-output parser, wire result).
		"scope.root":               {"seed-payload", "legacy"},
		"host.candidate":           {"seed-payload", "toolparse", "legacy"},
		"host.resolved":            {"seed-payload", "toolparse", "legacy"},
		"host.live":                {"seed-payload", "toolparse", "legacy"},
		"host.interesting":         {"seed-payload"},
		"port.open":                {"seed-payload", "legacy"},
		"dns.srv-hint":             {"seed-payload"},
		"endpoint.selected":        {"seed-payload", "toolparse", "legacy"},
		"endpoint.param:any":       {"seed-payload", "toolparse", "legacy"},
		"endpoint.param:id":        {"toolparse", "legacy", "lane3"},
		"endpoint.reflecting":      {"seed-payload", "toolparse"},
		"endpoint.stored-surface":  {"seed-payload", "legacy"},
		"surface.api":              {"seed-payload", "toolparse", "legacy"},
		"surface.spa":              {"seed-payload"},
		"js.bundle":                {"seed-payload", "toolparse", "legacy"},
		"url.corpus":               {"seed-payload"},
		"yield.thin":               {"seed-payload"},
		"oast.ready":               {"seed-payload"},
		"session.own":              {"seed-payload", "legacy"},
		"candidate:xss":            {"seed-payload"},
		"candidate:template-match": {"seed-payload"},
		// Legacy-only or legacy-conditional before lane3
		// (exact class/tech string had to match verbatim).
		"port.login-service": {"legacy", "lane3"},
		"candidate:secret":   {"lane3", "lane3-conditional"},
		"candidate:sqli":     {"legacy-conditional", "lane3", "lane3-conditional"},
		"tech:wordpress":     {"legacy-conditional", "lane3", "lane3-conditional"},
		"tech:joomla":        {"legacy-conditional", "lane3", "lane3-conditional"},
		"tech:iis":           {"legacy-conditional", "lane3", "lane3-conditional"},
		"tech:nextjs":        {"lane3", "lane3-conditional"},
		// No producer before lane3.
		"tech.version-known":     {"lane3"},
		"endpoint.graphql":       {"lane3", "lane3-conditional"},
		"endpoint.api-schema":    {"lane3", "lane3-conditional"},
		"ip.resolved":            {"lane3", "lane3-conditional"},
		"cloud.bucket-candidate": {"lane3", "lane3-conditional"},
		"surface.cloud-bucket":   {"lane3", "lane3-conditional"},
		"ip.dedicated":           {"lane3-conditional"},
		"cidr.in-scope":          {"lane3-conditional"},
		"dns.cname-dangling":     {"lane3-conditional"},
		// NEXT25 orch lane applicability gates.
		"surface.tls": {"lane3", "toolparse"},
		"port.smtp":   {"lane3", "toolparse"},
		// NEXT27 applicability gates.
		"surface.proxy": {"lane3", "legacy", "lane3-conditional"},
		// NEXT29 applicability gates.
		"tech.known":  {"lane3", "lane3-conditional"},
		"surface.waf": {"lane3", "lane3-conditional"},
		"tech:gitlab": {"lane3", "lane3-conditional"},
		"lang:python": {"lane3-conditional"},
		"lang:go":     {"lane3-conditional"},
		// NEXT30 applicability gates.
		"scope.wildcard":             {"lane3-conditional"},
		"scope.multi-root":           {"lane3-conditional"},
		"dns.subzone":                {"lane3"},
		"host.redirect":              {"lane3"},
		"host.candidate:permutation": {"lane3"},
		"asn.known":                  {"lane3-conditional"},
		// NEXT31 applicability gates.
		"host.resolved:multi": {"lane3"},
		"host.live:multi":     {"lane3"},
		// NEXT114 P1 producer sach.
		"key:cloud-provider": {"keys-gaps"},
		"org.terms-known":    {"bridge-whois"},
		// NEXT116 P2 producer sach.
		"key:findomain-sources":   {"keys-gaps-env"},
		"wordlist.target-derived": {"bridge-cewl"},
		// NEXT119 P3/P4 producer sach.
		"key:uncover": {"keys-gaps"},
	}
	flowCount := map[string]map[string]bool{}
	for _, set := range tools.SeedFlowRegistry().Sets {
		for _, fl := range set.Flows {
			for _, sig := range fl.Preconditions.Signals {
				if flowCount[sig] == nil {
					flowCount[sig] = map[string]bool{}
				}
				flowCount[sig][fl.ID] = true
			}
		}
	}
	var rows []SignalProducerRow
	for kind, flows := range flowCount {
		prod := producers[kind]
		if prod == nil && strings.HasPrefix(kind, "file.staged:") {
			prod = []string{"lane3-conditional"}
		}
		rows = append(rows, SignalProducerRow{
			Kind: kind, Flows: len(flows), Producers: prod,
		})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Kind < rows[j].Kind })
	return rows
}
