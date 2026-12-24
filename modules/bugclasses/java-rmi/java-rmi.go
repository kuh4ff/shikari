// Package javarmi implements BC27: Java RMI (CWE-502). IDENTIFY
// ONLY, severity Info. RMI references in JS chunks / inventory are
// noted with tier + parsed host/port/service where present. Live
// RMI needs a port scan / registry connection, which this hunter
// NEVER does - it is never claimed live.
//
// Remaining-B: longest-match dedup (java.rmi.registry no longer
// double-counts as java.rmi), tiered refs (rmi://host:port/service
// > LocateRegistry/Naming/jmxrmi/service:jmx > java.rmi import >
// RemoteException/UnicastRemoteObject prose), host/port/service
// extraction with placeholder labelling (example/internal hosts
// are labelled, still Info), sorted chunks, cap with denominator.
package javarmi

import (
	"fmt"
	"regexp"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for BC27.
type Hunter struct{}

// Meta returns the BC27 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC27", Slug: "java-rmi", Name: "Java RMI",
		CWE: "CWE-502", Ceiling: "Info", Mode: "identify",
		Summary: "Identify only: tiered RMI references in JS/inventory with host/port parsed; live RMI never claimed or probed.",
	}
}

var rmiURLRe = regexp.MustCompile(`rmi://([A-Za-z0-9._-]+)(?::([0-9]{1,5}))?(/[A-Za-z0-9._/-]*)?`)

// tierRefs in strength order; a weaker ref contained in a stronger
// matched ref is not double-counted.
var tierRefs = []struct {
	ref  string
	tier string
}{
	{"rmi://", "url"},
	{"LocateRegistry", "registry-api"},
	{"Naming.lookup", "registry-api"},
	{"Naming.rebind", "registry-api"},
	{"jmxrmi", "jmx"},
	{"service:jmx", "jmx"},
	{"java.rmi.registry", "import"},
	{"java.rmi", "import"},
	{"UnicastRemoteObject", "prose"},
	{"RemoteException", "prose"},
}

type rmiHit struct {
	ref, tier, host, port, service string
	placeholder                    bool
}

func findRMIHits(body string) []rmiHit {
	var hits []rmiHit
	seen := map[string]bool{}
	for _, m := range rmiURLRe.FindAllStringSubmatch(body, -1) {
		host, port, svc := m[1], m[2], m[3]
		if port != "" {
			pn := 0
			for _, d := range port {
				pn = pn*10 + int(d-'0')
			}
			if pn > 65535 {
				continue // not a real endpoint (rmi://h:99999)
			}
		}
		key := "rmi://" + host + ":" + port + svc
		if seen[key] {
			continue
		}
		seen[key] = true
		lh := strings.ToLower(host)
		placeholder := strings.Contains(lh, "example") || lh == "internal" ||
			strings.HasSuffix(lh, ".internal") || lh == "localhost"
		hits = append(hits, rmiHit{ref: key, tier: "url", host: host, port: port, service: svc, placeholder: placeholder})
	}
	matched := []string{}
	for _, tr := range tierRefs {
		if tr.ref == "rmi://" {
			continue
		}
		if !strings.Contains(body, tr.ref) {
			continue
		}
		contained := false
		for _, prev := range matched {
			if strings.Contains(prev, tr.ref) {
				contained = true
			}
		}
		if contained || seen[tr.ref] {
			continue
		}
		seen[tr.ref] = true
		matched = append(matched, tr.ref)
		hits = append(hits, rmiHit{ref: tr.ref, tier: tr.tier})
	}
	return hits
}

// findRMI kept for the pure unit test: distinct ref strings.
func findRMI(body string) []string {
	var out []string
	for _, h := range findRMIHits(body) {
		out = append(out, h.ref)
	}
	return out
}

// Run scans JS chunks and inventory paths for RMI references.
// Batch16: global dedup by ref (same java.rmi in 5 chunks + the
// inventory minted 6 notes and ate the cap), inventory arm scans
// the PATH only (rmi:// inside a ?next= query value is attacker
// text, not a surface) and respects scope.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	var skips []string
	n, total, oos := 0, 0, 0
	seenRef := map[string]bool{}
	emit := func(h rmiHit, u, where string) {
		if seenRef[h.ref] {
			return
		}
		seenRef[h.ref] = true
		total++
		if n >= 5 {
			return
		}
		n++
		detail := "tier=" + h.tier
		if h.host != "" {
			detail += fmt.Sprintf(" host=%s port=%s service=%s", h.host, h.port, h.service)
			if h.placeholder {
				detail += " (placeholder/example host - labelled, not candidate-grade alone)"
			}
		}
		out = append(out, spec.Cand(spec.IDFor("BC27", n), "bc_java-rmi",
			"Java RMI reference ("+h.ref+") in "+where+" (identify only)", spec.StripQueryFrag(u),
			"Info", "Low", "OWASP:2025 A08", "CWE-502",
			"identification only - "+detail+"; live RMI NOT verified (no registry connection or port probe from this hunter; corroborate with authorised port evidence before filing)"))
	}
	chunks, sk := spec.JSChunksRanked(c, inv, scope, 256) // laneN6: was 8/182 coverage hole; shared cache keeps fetch cost bounded
	skips = append(skips, sk...)
	for _, u := range spec.SortedChunkURLs(chunks) {
		for _, h := range findRMIHits(chunks[u]) {
			emit(h, u, "JS")
		}
	}
	for _, ep := range inv.Endpoints {
		if ep.URL != "" && scope != nil && !spec.InScopeURL(scope, ep.URL) {
			if len(findRMIHits(ep.Path)) > 0 {
				oos++
			}
			continue
		}
		for _, h := range findRMIHits(ep.Path) {
			emit(h, ep.URL, "inventory")
		}
	}
	if oos > 0 {
		skips = append(skips, fmt.Sprintf("java-rmi: %d RMI reference(s) on out-of-scope hosts not noted", oos))
	}
	if total > n {
		skips = append(skips, spec.CapNote("bc27", total, n))
	}
	if len(out) == 0 {
		skips = append(skips, fmt.Sprintf("no Java RMI references in %d JS chunk(s) or inventory paths", len(chunks)))
	}
	return out, skips
}

// Reconfirm for identify-mode hunters never re-probes.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	return false, "identification only - no re-probe"
}
