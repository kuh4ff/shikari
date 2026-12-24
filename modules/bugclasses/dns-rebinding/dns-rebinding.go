// Package dnsrebinding implements BC11: DNS rebinding (CWE-200).
// Inventory subdomains are resolved with net.LookupIP (read-only
// DNS, no HTTP). An A/AAAA record in RFC1918 / loopback / link-local
// / CGNAT ranges is a candidate — such a record lets an attacker
// website resolve an in-scope name to an internal address.
package dnsrebinding

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for BC11.
type Hunter struct{}

// Meta returns the BC11 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC11", Slug: "dns-rebinding", Name: "DNS Rebinding",
		CWE: "CWE-200", Ceiling: "High", Mode: "probe",
		Summary: "Inventory subdomains resolved via DNS; A/AAAA in private/loopback/link-local ranges = candidate.",
	}
}

var cgnat = &net.IPNet{IP: net.ParseIP("100.64.0.0"), Mask: net.CIDRMask(10, 32)}

// Batch16 extra non-routable ranges Go's IsPrivate misses:
// documentation TEST-NETs, 0.0.0.0/8, reserved 240/4, broadcast.
var extraNonRoutable = func() []*net.IPNet {
	var out []*net.IPNet
	for _, cidr := range []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "0.0.0.0/8", "240.0.0.0/4", "255.255.255.255/32", "192.0.0.0/24", "198.18.0.0/15"} {
		if _, n, err := net.ParseCIDR(cidr); err == nil {
			out = append(out, n)
		}
	}
	return out
}()

// isPrivateIP reports whether ip is non-routable from the public
// internet: loopback, RFC1918, ULA, link-local, unspecified, CGNAT.
func isPrivateIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4 // ::ffff:10.0.0.1 must classify as its v4 form
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	if cgnat.Contains(ip) {
		return true
	}
	for _, n := range extraNonRoutable {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// classifyIPs splits resolved addresses into private and public.
func classifyIPs(ips []net.IP) (private, public []net.IP) {
	for _, ip := range ips {
		if isPrivateIP(ip) {
			private = append(private, ip)
		} else {
			public = append(public, ip)
		}
	}
	return private, public
}

// inventoryHosts returns the unique hosts to resolve: in-scope
// hosts and inventory subdomains. Batch16: nil scope no longer
// panics (scope.Target was dereferenced first), URL hostname is
// used when Subdomain is empty (those rows were starved),
// wildcards/trailing dots/ports are normalised, output sorted.
func inventoryHosts(inv discovery.Inventory, scope *core.Scope) []string {
	hosts, _ := inventoryHostsCounted(inv, scope)
	return hosts
}

func inventoryHostsCounted(inv discovery.Inventory, scope *core.Scope) ([]string, int) {
	seen := map[string]bool{}
	var out []string
	oos := 0
	target := ""
	if scope != nil {
		target = strings.ToLower(strings.TrimSpace(scope.Target))
	}
	add := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		h = strings.TrimPrefix(h, "*.")
		h = strings.TrimSuffix(h, ".")
		if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h, "]") {
			h = h[:i]
		}
		if h == "" || h == target || seen[h] {
			return
		}
		if !scope.HostAllowed(h) {
			oos++
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	if scope != nil {
		for _, h := range scope.InScope {
			add(h)
		}
	}
	for _, ep := range inv.Endpoints {
		if ep.Subdomain != "" {
			add(ep.Subdomain)
		} else if u, err := url.Parse(ep.URL); err == nil {
			add(u.Hostname())
		}
	}
	sort.Strings(out)
	return out, oos
}

// lookupIP is the resolver seam (tests + timeout). System resolver:
// split-horizon internal DNS can return private answers by design;
// the proof says so instead of claiming rebinding.
var lookupIP = func(host string) ([]net.IP, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupIP(ctx, "ip", host)
}

// Run resolves inventory hosts (capped, timeout per lookup) and
// flags private answers. Batch16: unbounded serial LookupIP with
// no timeout could hang the hunt on 1000 subdomains; lookup
// failures are counted by class, not one skip per host; mixed
// public+private answers and a second-lookup flip are named
// (alternating answers are the actual rebinding shape).
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	var skips []string
	hosts, oos := inventoryHostsCounted(inv, scope)
	const maxHosts = 200
	checked := hosts
	if len(hosts) > maxHosts {
		checked = hosts[:maxHosts]
		skips = append(skips, fmt.Sprintf("dns-rebinding: %d in-scope hosts, resolution capped at %d", len(hosts), maxHosts))
	}
	if oos > 0 {
		skips = append(skips, fmt.Sprintf("dns-rebinding: %d out-of-scope host(s) not resolved", oos))
	}
	n, nxdomain, lookupFail := 0, 0, 0
	for _, host := range checked {
		ips, err := lookupIP(host)
		if err != nil {
			if de, ok := err.(*net.DNSError); ok && de.IsNotFound {
				nxdomain++
			} else {
				lookupFail++
			}
			continue
		}
		priv, pub := classifyIPs(ips)
		if len(priv) == 0 {
			continue
		}
		// Second lookup: a flip between public and private answer
		// sets is the rebinding shape; a stable private answer is
		// usually split-horizon/internal naming.
		flip := ""
		if ips2, err2 := lookupIP(host); err2 == nil {
			priv2, pub2 := classifyIPs(ips2)
			if (len(pub) > 0) != (len(pub2) > 0) || (len(priv) > 0) != (len(priv2) > 0) {
				flip = "; second lookup answer set flipped public/private mix (rebinding shape - verify TTL manually)"
			}
		}
		n++
		var strs []string
		for _, ip := range priv {
			strs = append(strs, ip.String())
		}
		mixed := ""
		if len(pub) > 0 {
			mixed = fmt.Sprintf("; mixed public+private answers (%d public)", len(pub))
		}
		out = append(out, spec.Cand(spec.IDFor("BC11", n), "bc_dns-rebinding",
			"In-scope host resolves to private address (not rebinding proof): "+host+" -> "+strings.Join(strs, ", "),
			"https://"+host, "Low", "Low", "OWASP:2025 A01", "CWE-200",
			"host: "+host+"; private: "+strings.Join(strs, ", ")+"; all: "+ipsString(ips)+mixed+flip+"; system-resolver answer (split-horizon DNS returns private by design); rebinding NOT proven - needs TTL/alternation evidence"))
	}
	if nxdomain > 0 {
		skips = append(skips, fmt.Sprintf("dns-rebinding: %d host(s) NXDOMAIN", nxdomain))
	}
	if lookupFail > 0 {
		skips = append(skips, fmt.Sprintf("dns-rebinding: %d host(s) lookup failed/timed out (inconclusive, not clean)", lookupFail))
	}
	if len(out) == 0 {
		skips = append(skips, fmt.Sprintf("no inventory host resolved to a private address (%d host(s) checked)", len(checked)))
	}
	return out, skips
}

func ipsString(ips []net.IP) string {
	var s []string
	for _, ip := range ips {
		s = append(s, ip.String())
	}
	return strings.Join(s, ", ")
}

// Reconfirm re-resolves the host and checks the same private address
// is still returned.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	host := cd.URL
	if strings.HasPrefix(host, "https://") {
		host = strings.TrimPrefix(host, "https://")
	}
	host = strings.SplitN(host, "/", 2)[0]
	want := ""
	if i := strings.Index(cd.Proof, "private: "); i >= 0 {
		rest := cd.Proof[i+len("private: "):]
		if j := strings.Index(rest, ";"); j >= 0 {
			want = rest[:j]
		} else {
			want = rest
		}
	}
	ips, err := lookupIP(host)
	if err != nil {
		return false, "DNS lookup failed on re-probe for " + host + ": " + err.Error()
	}
	priv, _ := classifyIPs(ips)
	wantSet := map[string]bool{}
	for _, w := range strings.Split(want, ",") {
		wantSet[strings.TrimSpace(w)] = true
	}
	for _, ip := range priv {
		// Batch16: exact IP match - Contains() let 10.0.0.1
		// "reproduce" against a wanted 10.0.0.10.
		if want == "" || wantSet[ip.String()] {
			return true, "reproduced: " + host + " still resolves to private address " + ip.String()
		}
	}
	return false, "no private address on re-probe for " + host + " (now: " + ipsString(ips) + ")"
}
