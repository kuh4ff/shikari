package proxy

import (
	"net/http"
	"net/url"
	"sync"
	"time"
)

// TransportFor builds (and caches) one *http.Transport per
// proxy URL, so connections through the same proxy are pooled
// instead of re-dialled per request. A nil proxy URL returns
// the default transport (direct connection — the caller's
// existing behaviour, unchanged).
//
// The cache is process-wide: transports hold connection pools,
// and rebuilding one per request would defeat keep-alive.
var (
	transportMu    sync.Mutex
	transportCache = map[string]*http.Transport{}
)

// TransportFor returns the cached transport for proxyURL.
func TransportFor(proxyURL *url.URL) *http.Transport {
	if proxyURL == nil {
		if base, ok := http.DefaultTransport.(*http.Transport); ok {
			return base
		}
		return &http.Transport{}
	}
	key := proxyURL.String()
	transportMu.Lock()
	defer transportMu.Unlock()
	if tr, ok := transportCache[key]; ok {
		return tr
	}
	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = base.Clone()
	} else {
		// DefaultTransport was replaced by a non-*Transport
		// RoundTripper: fall back to a plain transport so the
		// proxy still works instead of panicking on the cast.
		tr = &http.Transport{}
	}
	tr.Proxy = http.ProxyURL(proxyURL)
	// The proxy must not hold a request hostage: the client's
	// own 15 s timeout still bounds the whole request, and
	// the transport's dial/TLS timeouts stay at the defaults.
	tr.ResponseHeaderTimeout = 15 * time.Second
	transportCache[key] = tr
	return tr
}

// ClientFor builds an *http.Client that sends through proxyURL
// (or direct when proxyURL is nil), with the same 15 s timeout
// the core client uses. noRedirect disables redirect following
// (payload probes inspect 3xx, never follow them off-scope).
func ClientFor(proxyURL *url.URL, noRedirect bool) *http.Client {
	c := &http.Client{
		Timeout:   15 * time.Second,
		Transport: TransportFor(proxyURL),
	}
	if noRedirect {
		c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	return c
}
