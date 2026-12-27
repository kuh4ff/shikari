package tui

// NEXT27-FE target reachability preflight (frontend audit,
// muse.ai DNS-fail class): the hunt setup used to ask all
// seven consent cards, offer a multi-GB tool install, then
// burn dozens of exchanges against a host that never answered
// (26 Dec human test: 142 exchanges, 0 answered, NOT PROBED).
// After the user confirms scope — never before, so no traffic
// leaves for an unconfirmed host — one benign GET checks the
// seed origin answers at all. Unreachable shows a warning
// card BEFORE the consent cards: default back to target
// input, continue-anyway is an explicit Yes with the NOT
// PROBED consequence named. Reachable prints one line and
// adds no card. This probe grants nothing: scope, approve,
// payload and exploit gates are untouched.

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"charm.land/huh/v2"
)

// Reachability is the preflight verdict for one confirmed host.
type Reachability struct {
	Host      string
	Origin    string // origin that answered (or last tried)
	Reachable bool
	Status    int    // HTTP status when answered, 0 otherwise
	Reason    string // dns | connect | tls | timeout | http
	Detail    string // one-line human detail, no secrets
}

// reachabilityTimeout bounds the whole preflight (DNS + up to
// two origin tries). A hunt must never hang on this check.
const reachabilityTimeout = 8 * time.Second

// benchmarkNet is 198.18.0.0/15 (RFC 2544 benchmarking),
// the range wildcard/proxy resolvers use for fake answers.
var benchmarkNet = func() *net.IPNet {
	_, n, _ := net.ParseCIDR("198.18.0.0/15")
	return n
}()

// ProbeReachability checks host (seedOrigin when the user
// typed scheme+port, e.g. a lab twin) with at most two benign
// GET / requests: the seed origin, or https then http. Any
// HTTP status counts as reachable — a 403/401 SPA shell is a
// live surface; only transport failure is unreachable.
func ProbeReachability(host, seedOrigin string) Reachability {
	host = strings.ToLower(strings.TrimSpace(host))
	r := Reachability{Host: host}
	ctx, cancel := context.WithTimeout(context.Background(), reachabilityTimeout)
	defer cancel()

	// DNS first for bare hostnames: a resolve failure is the
	// muse.ai class and needs no HTTP attempt at all. IPs and
	// localhost skip the lookup (nothing to resolve).
	if net.ParseIP(host) == nil && host != "localhost" {
		addrs, err := net.DefaultResolver.LookupHost(ctx, host)
		if err != nil {
			r.Reason = "dns"
			r.Detail = fmt.Sprintf("DNS lookup failed for %s — the host does not resolve from this machine/network", host)
			return r
		}
		// Wildcard/proxy resolvers answer EVERY name with a
		// 198.18.0.0/15 benchmark-range address (this VM does:
		// unreachable.invalid -> 198.18.99.192). That range is
		// never a real public host, so all-benchmark answers
		// mean the name does not really resolve here.
		if len(addrs) > 0 {
			allBenchmark := true
			for _, a := range addrs {
				ip := net.ParseIP(a)
				if ip == nil || !benchmarkNet.Contains(ip) {
					allBenchmark = false
					break
				}
			}
			if allBenchmark {
				r.Reason = "dns"
				r.Detail = fmt.Sprintf("DNS for %s returned only benchmark-range address(es) %s (wildcard/proxy resolver) — the host does not really resolve from this machine/network", host, strings.Join(addrs, ","))
				return r
			}
		}
	}

	origins := []string{}
	if strings.TrimSpace(seedOrigin) != "" {
		origins = append(origins, strings.TrimSuffix(strings.TrimSpace(seedOrigin), "/"))
	} else {
		origins = append(origins, "https://"+host, "http://"+host)
	}
	client := &http.Client{
		Timeout: 4 * time.Second,
		// One request, no redirect chase: a 3xx already
		// proves the surface answers.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			// Reachability only: a self-signed lab twin is
			// still a live surface. The hunt's own client
			// keeps full TLS verification; nothing here
			// reads a body or sends credentials.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // liveness probe, no data read
			DialContext: (&net.Dialer{
				Timeout: 3 * time.Second,
			}).DialContext,
		},
	}
	var lastErr error
	for _, origin := range origins {
		r.Origin = origin
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/", nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "SHIKARI reachability preflight (one benign GET, scope confirmed)")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		resp.Body.Close()
		r.Reachable = true
		r.Status = resp.StatusCode
		r.Reason = "http"
		r.Detail = fmt.Sprintf("%s answered HTTP %d", origin, resp.StatusCode)
		return r
	}
	r.Reason, r.Detail = classifyReachabilityError(host, lastErr)
	return r
}

func classifyReachabilityError(host string, err error) (string, string) {
	if err == nil {
		return "connect", host + " did not answer"
	}
	s := err.Error()
	switch {
	case strings.Contains(s, "no such host"), strings.Contains(s, "DNS"), strings.Contains(s, "dns"):
		return "dns", fmt.Sprintf("DNS lookup failed for %s — the host does not resolve from this machine/network", host)
	case strings.Contains(s, "tls"), strings.Contains(s, "certificate"), strings.Contains(s, "TLS"):
		return "tls", fmt.Sprintf("TLS handshake with %s failed — the port answers but not as HTTPS", host)
	case strings.Contains(s, "timeout"), strings.Contains(s, "deadline"):
		return "timeout", fmt.Sprintf("%s did not answer within the preflight timeout — filtered, down, or too slow from here", host)
	default:
		return "connect", fmt.Sprintf("connection to %s failed — nothing answered on https/http from this machine", host)
	}
}

// ReachabilityLine is the one-line verdict printed in hunt
// setup either way, so the check is never silent.
func (r Reachability) ReachabilityLine() string {
	if r.Reachable {
		return "target reachability: OK — " + r.Detail
	}
	return "target reachability: UNREACHABLE — " + r.Detail
}

// ConfirmUnreachableContinue is the warning card shown only
// when the preflight fails. Default No = back to target
// input (no consent cards answered, no install offered, no
// exchanges burned). Yes continues with the consequence
// named: the hunt will record NOT PROBED, not a clean result.
func ConfirmUnreachableContinue(r Reachability) (bool, error) {
	var ok bool
	title := fmt.Sprintf(
		"Target %s is UNREACHABLE from here: %s.\n"+
			"If you hunt now, every request will fail the same way and the result is NOT PROBED — never a clean 0-bug result. "+
			"Fix DNS/network/VPN first, or continue only to record the unreachable proof.",
		r.Host, r.Detail)
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewConfirm().Title(title).
				Affirmative("Yes, hunt anyway (record NOT PROBED)").
				Negative("No, back to target input (recommended)").Value(&ok),
		),
	)
	if err := runObservedForm("hunt.reachability-unreachable", form); err != nil {
		return false, err
	}
	return ok, nil
}

// ReachabilityPreflightEnabled: SHIKARI_NO_PREFLIGHT=1 opts
// out (named, for scripted/lab rigs that seed their own
// surface check). Default on.
func ReachabilityPreflightEnabled() bool {
	return strings.TrimSpace(os.Getenv("SHIKARI_NO_PREFLIGHT")) != "1"
}
