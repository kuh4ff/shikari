package core

// Legitimate DNS resolution for SHIKARI (wave7 Worker C).
//
// What this is: operator-chosen resolver selection (system, an
// explicit ordered server list, or DNS-over-HTTPS), wildcard-DNS
// detection/filtering for subdomain enumeration, a resolution
// cache, and IP pinning for the scope guard (DNS-rebinding
// protection: resolve once, validate every address, dial only
// the pinned addresses).
//
// What this deliberately is NOT: IP rotation, proxy pools or
// WAF/rate-limit evasion. Failover always starts at the primary
// resolver and moves down the operator's list only when that
// resolver fails; the source string and stats report every
// failover honestly. Nothing here changes the source IP of
// traffic or spreads requests across resolvers to dodge limits.
//
// Patterns follow shuffledns/massdns wildcard handling (probe
// random names; names answering with only the wildcard address
// set are false positives, exceptions are real) and the OWASP
// SSRF guidance (validate the resolved IP, pin it through the
// connection, reject if ANY record is private/reserved).
// DoH uses the RFC 8484 wire format (application/dns-message),
// not a provider JSON profile.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// DNSConfig is the operator's resolver choice. Zero value means
// system resolver, pinning on (see DNSConfigFromScope).
type DNSConfig struct {
	// Servers is the ordered resolver list, each an IP or
	// IP:port (IPv6 in brackets). Empty = system resolver.
	// Order is failover order only, never rotation.
	Servers []string
	// DoHURL is an RFC 8484 endpoint (https; plain http only
	// for a loopback lab endpoint). When set it is tried
	// first, with honest failover to Servers/system.
	DoHURL string
	// AllowPrivate permits in-scope hostnames to resolve to
	// private/loopback addresses (internal lab targets). Off
	// by default: a public name flipping to a private address
	// is the rebinding shape and is blocked.
	AllowPrivate bool
	// Pin enables resolve-validate-pin dialling in the HTTP
	// client. Default on; SHIKARI_DNS_PIN=0 turns it off and
	// doctor reports that as WARN.
	Pin      bool
	Timeout  time.Duration // per-resolver attempt; 0 = 3s
	CacheTTL time.Duration // 0 = 60s
}

// DNSConfigFromScope resolves config precedence:
// env (SHIKARI_DNS_RESOLVERS, SHIKARI_DOH_URL,
// SHIKARI_DNS_ALLOW_PRIVATE, SHIKARI_DNS_PIN) > scope.yaml
// (dns_resolvers, doh_url, allow_private_ips) > defaults
// (system resolver, pin on, private blocked).
func DNSConfigFromScope(s *Scope) DNSConfig {
	cfg := DNSConfig{Pin: true}
	if s != nil {
		cfg.Servers = append(cfg.Servers, s.DNSResolvers...)
		cfg.DoHURL = strings.TrimSpace(s.DoHURL)
		cfg.AllowPrivate = s.AllowPrivateIPs
	}
	if v := strings.TrimSpace(os.Getenv("SHIKARI_DNS_RESOLVERS")); v != "" {
		cfg.Servers = nil
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				cfg.Servers = append(cfg.Servers, p)
			}
		}
	}
	if v := strings.TrimSpace(os.Getenv("SHIKARI_DOH_URL")); v != "" {
		cfg.DoHURL = v
	}
	if v := strings.TrimSpace(os.Getenv("SHIKARI_DNS_ALLOW_PRIVATE")); v != "" {
		cfg.AllowPrivate = v == "1" || strings.EqualFold(v, "true")
	}
	if v := strings.TrimSpace(os.Getenv("SHIKARI_DNS_PIN")); v != "" {
		cfg.Pin = !(v == "0" || strings.EqualFold(v, "false"))
	}
	return cfg
}

// normalizeServer validates one resolver entry and returns
// host:port form (default port 53).
func normalizeServer(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", fmt.Errorf("empty resolver entry")
	}
	if ip, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return net.JoinHostPort(ip.String(), "53"), nil
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return "", fmt.Errorf("resolver %q is not an IP or IP:port", s)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return "", fmt.Errorf("resolver %q host is not an IP", s)
	}
	if port == "" {
		port = "53"
	}
	return net.JoinHostPort(ip.String(), port), nil
}

// Validate checks the config shape. It makes no network call.
func (c DNSConfig) Validate() error {
	for _, s := range c.Servers {
		if _, err := normalizeServer(s); err != nil {
			return err
		}
	}
	if c.DoHURL != "" {
		u, err := url.Parse(c.DoHURL)
		if err != nil || u.Host == "" {
			return fmt.Errorf("doh_url %q is not a valid URL", c.DoHURL)
		}
		if u.Scheme != "https" {
			host := u.Hostname()
			ip, perr := netip.ParseAddr(host)
			if u.Scheme != "http" || perr != nil || !ip.IsLoopback() {
				return fmt.Errorf("doh_url %q must be https (plain http only for a loopback lab endpoint)", c.DoHURL)
			}
		}
	}
	return nil
}

// Describe is the one-line honest summary doctor prints.
func (c DNSConfig) Describe() string {
	parts := []string{}
	switch {
	case c.DoHURL != "":
		parts = append(parts, "doh "+c.DoHURL)
		if len(c.Servers) > 0 {
			parts = append(parts, "failover resolvers "+strings.Join(c.Servers, ","))
		} else {
			parts = append(parts, "failover system resolver")
		}
	case len(c.Servers) > 0:
		parts = append(parts, "resolvers "+strings.Join(c.Servers, ",")+" (ordered failover, no rotation)")
	default:
		parts = append(parts, "system resolver")
	}
	if c.Pin {
		parts = append(parts, "pin on (rebinding guard)")
	} else {
		parts = append(parts, "pin OFF (SHIKARI_DNS_PIN=0)")
	}
	if c.AllowPrivate {
		parts = append(parts, "private IPs allowed (lab)")
	} else {
		parts = append(parts, "private IPs blocked")
	}
	return strings.Join(parts, "; ")
}

// reservedPrefixes are ranges netip does not classify as
// private but that must never be a validated public answer:
// documentation, benchmarking, CGNAT, link-local (incl. cloud
// metadata 169.254.169.254), multicast and reserved space.
var reservedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("2001:db8::/32"),
}

// IsForbiddenIP reports whether addr may never be accepted as
// the public resolution of an in-scope hostname: private,
// loopback, link-local, multicast, unspecified or reserved.
// IPv4-in-IPv6 forms are unmapped before checking, so
// ::ffff:10.0.0.1 cannot smuggle a private address past.
func IsForbiddenIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() ||
		addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() ||
		addr.IsInterfaceLocalMulticast() {
		return true
	}
	for _, p := range reservedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return !addr.IsGlobalUnicast()
}

// DNSStats counts cache and failover behaviour for honest
// reporting (doctor / lab proof), never for evasion tuning.
type DNSStats struct {
	Hits      int
	Misses    int
	Failovers int
	Queries   int
}

type dnsCacheEntry struct {
	addrs   []netip.Addr
	expires time.Time
}

type dnsPin struct {
	addrs   []netip.Addr
	expires time.Time
}

// DNSResolver resolves hostnames through the configured
// transport with caching, ordered failover and pinning.
type DNSResolver struct {
	cfg DNSConfig

	// LookupFunc, when set, replaces every transport: server
	// is "doh", a normalized resolver host:port, or "" for the
	// system resolver. It is the lab/test seam (local wildcard
	// zone, rebinding sequence); production leaves it nil.
	LookupFunc func(ctx context.Context, server, host string) ([]netip.Addr, error)
	// DoHClient overrides the DoH HTTP client (lab sim).
	DoHClient *http.Client
	// Now overrides the clock (cache/pin expiry tests).
	Now func() time.Time

	mu    sync.Mutex
	cache map[string]dnsCacheEntry
	pins  map[string]dnsPin
	stats DNSStats
}

func NewDNSResolver(cfg DNSConfig) *DNSResolver {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 3 * time.Second
	}
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = 60 * time.Second
	}
	return &DNSResolver{cfg: cfg, cache: map[string]dnsCacheEntry{}, pins: map[string]dnsPin{}}
}

// Config returns the resolver's config.
func (r *DNSResolver) Config() DNSConfig { return r.cfg }

// Stats returns a snapshot of the counters.
func (r *DNSResolver) Stats() DNSStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stats
}

func (r *DNSResolver) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// attempts lists transports in failover order: DoH first when
// configured, then each server in operator order, else system.
// Always the same order - failover, never rotation.
func (r *DNSResolver) attempts() []string {
	var out []string
	if r.cfg.DoHURL != "" {
		out = append(out, "doh")
	}
	for _, s := range r.cfg.Servers {
		if n, err := normalizeServer(s); err == nil {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		out = append(out, "")
	}
	return out
}

func sourceName(server string) string {
	switch server {
	case "doh":
		return "doh"
	case "":
		return "system"
	default:
		return "resolver:" + server
	}
}

// Resolve returns the A+AAAA addresses for host and where the
// answer came from ("cache", "doh", "resolver:<ip:port>",
// "system", prefixed "failover(N)->" when earlier transports
// failed). IP literals and localhost never hit the network.
func (r *DNSResolver) Resolve(ctx context.Context, host string) ([]netip.Addr, string, error) {
	host = normalizeHost(host)
	if host == "" {
		return nil, "", fmt.Errorf("dns: empty host")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}, "literal", nil
	}
	if host == "localhost" {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")}, "localhost", nil
	}
	if err := r.cfg.Validate(); err != nil {
		return nil, "", fmt.Errorf("dns config: %w", err)
	}
	r.mu.Lock()
	if e, ok := r.cache[host]; ok && r.now().Before(e.expires) {
		r.stats.Hits++
		addrs := append([]netip.Addr(nil), e.addrs...)
		r.mu.Unlock()
		return addrs, "cache", nil
	}
	r.stats.Misses++
	r.mu.Unlock()

	var lastErr error
	failed := 0
	for _, server := range r.attempts() {
		addrs, ttl, err := r.lookup(ctx, server, host)
		r.mu.Lock()
		r.stats.Queries++
		r.mu.Unlock()
		if err == nil && len(addrs) > 0 {
			addrs = dedupeAddrs(addrs)
			if ttl <= 0 || ttl > 5*time.Minute {
				ttl = r.cfg.CacheTTL
			}
			if ttl < 5*time.Second {
				ttl = 5 * time.Second
			}
			r.mu.Lock()
			r.cache[host] = dnsCacheEntry{addrs: addrs, expires: r.now().Add(ttl)}
			r.mu.Unlock()
			src := sourceName(server)
			if failed > 0 {
				src = fmt.Sprintf("failover(%d)->%s", failed, src)
			}
			return append([]netip.Addr(nil), addrs...), src, nil
		}
		if err == nil {
			err = fmt.Errorf("no A/AAAA records")
		}
		lastErr = err
		// NXDOMAIN is an answer, not a resolver failure:
		// do not shop other resolvers for a different one.
		if isNXDOMAIN(err) {
			break
		}
		failed++
		r.mu.Lock()
		r.stats.Failovers++
		r.mu.Unlock()
	}
	return nil, "", fmt.Errorf("dns resolve %s: %w", host, lastErr)
}

func isNXDOMAIN(err error) bool {
	var de *net.DNSError
	if errors.As(err, &de) && de.IsNotFound {
		return true
	}
	return strings.Contains(err.Error(), "NXDOMAIN")
}

func dedupeAddrs(in []netip.Addr) []netip.Addr {
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, a := range in {
		a = a.Unmap()
		if a.IsValid() && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Compare(out[j]) < 0 })
	return out
}

func (r *DNSResolver) lookup(ctx context.Context, server, host string) ([]netip.Addr, time.Duration, error) {
	if r.LookupFunc != nil {
		ctx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
		defer cancel()
		addrs, err := r.LookupFunc(ctx, server, host)
		return addrs, 0, err
	}
	switch server {
	case "doh":
		ctx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
		defer cancel()
		return r.lookupDoH(ctx, host)
	case "":
		ctx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
		defer cancel()
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, 0, err
		}
		return ipAddrs(ips), 0, nil
	default:
		return r.lookupExplicit(ctx, server, host)
	}
}

// lookupExplicit queries one operator-chosen resolver: UDP
// first (full per-attempt timeout, the normal path), then —
// only when UDP fails without an answer — TCP to the same
// server (RFC 7766: DNS over TCP is not optional). UDP/53 is
// commonly blocked or mangled by middleboxes while TCP/53
// passes; without this fallback such a network made every
// explicit-resolver lookup time out even though the resolver
// was reachable. NXDOMAIN is an answer, never retried, and a
// cancelled caller context stops both attempts. The success
// path is unchanged; only the already-failing path spends one
// extra attempt before reporting the error.
func (r *DNSResolver) lookupExplicit(ctx context.Context, server, host string) ([]netip.Addr, time.Duration, error) {
	attempt := func(network string) ([]netip.Addr, error) {
		actx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
		defer cancel()
		res := &net.Resolver{PreferGo: true, Dial: func(dctx context.Context, reqNetwork, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: r.cfg.Timeout}
			// Respect the requested network within the
			// attempt: Go's resolver retries over TCP
			// when a UDP answer is truncated (TC bit).
			// Forcing "udp" here broke that retry — a
			// truncated answer could never be re-fetched
			// whole. The TCP attempt forces tcp so a
			// dead UDP path is not re-tried as-is.
			if network == "tcp" {
				reqNetwork = "tcp"
			}
			return d.DialContext(dctx, reqNetwork, server)
		}}
		ips, err := res.LookupIPAddr(actx, host)
		if err != nil {
			return nil, err
		}
		return ipAddrs(ips), nil
	}
	addrs, err := attempt("udp")
	if err == nil {
		return addrs, 0, nil
	}
	if isNXDOMAIN(err) || ctx.Err() != nil {
		return nil, 0, err
	}
	addrs, tcpErr := attempt("tcp")
	if tcpErr != nil {
		return nil, 0, err // report the primary UDP failure
	}
	return addrs, 0, nil
}

func ipAddrs(ips []net.IPAddr) []netip.Addr {
	var out []netip.Addr
	for _, ip := range ips {
		if a, ok := netip.AddrFromSlice(ip.IP); ok {
			out = append(out, a.Unmap())
		}
	}
	return out
}

// lookupDoH speaks RFC 8484 wire format: POST
// application/dns-message for A and AAAA, parse the answers
// and the minimum TTL.
func (r *DNSResolver) lookupDoH(ctx context.Context, host string) ([]netip.Addr, time.Duration, error) {
	client := r.DoHClient
	if client == nil {
		client = &http.Client{Timeout: r.cfg.Timeout}
	}
	var out []netip.Addr
	var minTTL time.Duration
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		msg := new(dns.Msg)
		msg.SetQuestion(dns.Fqdn(host), qtype)
		msg.RecursionDesired = true
		wire, err := msg.Pack()
		if err != nil {
			return nil, 0, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.cfg.DoHURL, bytes.NewReader(wire))
		if err != nil {
			return nil, 0, err
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := client.Do(req)
		if err != nil {
			return nil, 0, err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		resp.Body.Close()
		if err != nil {
			return nil, 0, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, 0, fmt.Errorf("doh http %d", resp.StatusCode)
		}
		ans := new(dns.Msg)
		if err := ans.Unpack(body); err != nil {
			return nil, 0, fmt.Errorf("doh unpack: %w", err)
		}
		if ans.Rcode == dns.RcodeNameError {
			return nil, 0, fmt.Errorf("NXDOMAIN %s", host)
		}
		if ans.Rcode != dns.RcodeSuccess {
			return nil, 0, fmt.Errorf("doh rcode %s", dns.RcodeToString[ans.Rcode])
		}
		for _, rr := range ans.Answer {
			var ip net.IP
			switch rec := rr.(type) {
			case *dns.A:
				ip = rec.A
			case *dns.AAAA:
				ip = rec.AAAA
			default:
				continue
			}
			if a, ok := netip.AddrFromSlice(ip); ok {
				out = append(out, a.Unmap())
				ttl := time.Duration(rr.Header().Ttl) * time.Second
				if minTTL == 0 || ttl < minTTL {
					minTTL = ttl
				}
			}
		}
	}
	return out, minTTL, nil
}

// ResolveValidated resolves and validates every address, then
// pins the set. explicit means the operator named this exact
// host as an IP literal / localhost in scope, so a private
// answer is the target itself, not a rebinding flip. Any
// forbidden address in the set blocks the whole name (the
// multi-record public+private trick).
func (r *DNSResolver) ResolveValidated(ctx context.Context, host string, explicit bool) ([]netip.Addr, string, error) {
	return r.resolveValidated(ctx, host, explicit, false)
}

// ForceResolveValidated bypasses the cache and re-checks the
// fresh answer against the active pin: a changed or private
// second answer is reported as rebinding and blocked.
func (r *DNSResolver) ForceResolveValidated(ctx context.Context, host string, explicit bool) ([]netip.Addr, string, error) {
	return r.resolveValidated(ctx, host, explicit, true)
}

func (r *DNSResolver) resolveValidated(ctx context.Context, host string, explicit, force bool) ([]netip.Addr, string, error) {
	host = normalizeHost(host)
	if force {
		r.mu.Lock()
		delete(r.cache, host)
		r.mu.Unlock()
	}
	addrs, source, err := r.Resolve(ctx, host)
	if err != nil {
		return nil, source, err
	}
	if !explicit && !r.cfg.AllowPrivate {
		for _, a := range addrs {
			if IsForbiddenIP(a) {
				return nil, source, fmt.Errorf("dns rebinding guard: %s resolves to private/reserved %s - blocked (set allow_private_ips: true in scope.yaml only for an authorized internal lab target)", host, a)
			}
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if pin, ok := r.pins[host]; ok && r.now().Before(pin.expires) {
		pinned := map[netip.Addr]bool{}
		for _, a := range pin.addrs {
			pinned[a] = true
		}
		for _, a := range addrs {
			if !pinned[a] {
				return nil, source, fmt.Errorf("dns rebinding guard: %s pinned to %v, new answer %v - blocked", host, pin.addrs, addrs)
			}
		}
		return addrs, source, nil
	}
	r.pins[host] = dnsPin{addrs: append([]netip.Addr(nil), addrs...), expires: r.now().Add(r.cfg.CacheTTL)}
	return addrs, source, nil
}

// DialContext returns a dialer that enforces the scope guard
// at connect time (so a redirect to an out-of-scope host is
// refused even though only the first URL was checked), then
// dials only the pinned, validated addresses. The transport
// still sees the original hostname for TLS SNI / certificate
// verification and the Host header; only the TCP destination
// is the pinned IP. IPv4 and IPv6 answers are both tried.
func (r *DNSResolver) DialContext(scope *Scope) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		host = normalizeHost(host)
		if !scope.HostAllowed(host) {
			return nil, fmt.Errorf("scope guard: dial host %s is out of scope", host)
		}
		_, explicitErr := netip.ParseAddr(host)
		explicit := explicitErr == nil || host == "localhost"
		addrs, _, err := r.ResolveValidated(ctx, host, explicit)
		if err != nil {
			return nil, err
		}
		dialer := net.Dialer{Timeout: 10 * time.Second}
		var lastErr error
		for _, a := range addrs {
			if network == "tcp4" && !a.Is4() {
				continue
			}
			if network == "tcp6" && !a.Is6() {
				continue
			}
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(a.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("no %s address for %s", network, host)
		}
		return nil, lastErr
	}
}

// DetectWildcard probes random, certainly-nonexistent labels
// under domain (the shuffledns/massdns pattern). Two or more
// random names answering with a shared address set proves a
// wildcard; the returned set is the wildcard answer. A probe
// error (offline, NXDOMAIN) means no wildcard is proven.
func (r *DNSResolver) DetectWildcard(ctx context.Context, domain string) (map[netip.Addr]bool, bool, error) {
	domain = normalizeHost(domain)
	sets := []map[netip.Addr]bool{}
	for i := 0; i < 3; i++ {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, false, err
		}
		probe := "shikari-wildcard-" + hex.EncodeToString(b[:]) + "." + domain
		addrs, _, err := r.Resolve(ctx, probe)
		if err != nil {
			if isNXDOMAIN(err) {
				return nil, false, nil
			}
			continue
		}
		set := map[netip.Addr]bool{}
		for _, a := range addrs {
			set[a] = true
		}
		sets = append(sets, set)
	}
	if len(sets) < 2 {
		return nil, false, nil
	}
	// Intersection of the probe answers is the wildcard set;
	// an empty intersection means answers differ per name
	// (not a plain wildcard) - claim nothing.
	wild := map[netip.Addr]bool{}
	for a := range sets[0] {
		wild[a] = true
	}
	for _, set := range sets[1:] {
		for a := range wild {
			if !set[a] {
				delete(wild, a)
			}
		}
	}
	if len(wild) == 0 {
		return nil, false, nil
	}
	return wild, true, nil
}

// FilterWildcardHosts splits resolved hosts into kept (at
// least one address outside the wildcard set - a real
// exception hiding in a wildcard zone) and dropped (every
// address is a wildcard answer - a false subdomain). keep is
// never dropped (the seed target).
func FilterWildcardHosts(hosts map[string][]netip.Addr, wild map[netip.Addr]bool, keep string) (kept, dropped []string) {
	for host, addrs := range hosts {
		if host == keep || len(addrs) == 0 {
			kept = append(kept, host)
			continue
		}
		real := false
		for _, a := range addrs {
			if !wild[a.Unmap()] {
				real = true
				break
			}
		}
		if real {
			kept = append(kept, host)
		} else {
			dropped = append(dropped, host)
		}
	}
	sort.Strings(kept)
	sort.Strings(dropped)
	return kept, dropped
}
