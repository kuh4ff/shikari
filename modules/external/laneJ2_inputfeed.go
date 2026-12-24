package external

import (
	"net/url"
	"shikari/discovery"
	"sort"
	"strings"
)

// Lane J2 input-feed helpers (20 Dec 2026, 0.144 real run:
// endpoints 800, param endpoints 67, dalfox pre-flight saw only
// the first 5 param shapes and x8 probed the first 5 param URLs
// in inventory order). Param consumers must see shape-diverse
// input: the same path+param-names shape once, distinct shapes
// first, so a reflecting/hidden-param surface at inventory
// position 40 is not starved by five copies of shape one.

// laneJ2ShapeKey is host+path+sorted param names.
func laneJ2ShapeKey(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	var names []string
	for k := range u.Query() {
		names = append(names, k)
	}
	sort.Strings(names)
	return u.Host + u.Path + "?" + strings.Join(names, ",")
}

// laneJ2ShapeDiverse returns up to max URLs, one per shape, in
// input order. Duplicates of a shape never consume a slot.
func laneJ2ShapeDiverse(urls []string, max int) []string {
	if max <= 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, u := range urls {
		if len(out) >= max {
			break
		}
		k := laneJ2ShapeKey(u)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, u)
	}
	return out
}

// laneJ2DalfoxPool builds the dalfox reflection pre-flight pool
// from the inventory directly. paramURLs() synthesises only
// Params[0] into the query when the URL has none, so x8/arjun
// merged hidden params beyond the first never reached dalfox
// (J1 cross-check, 0.144 run: x8 merged params, dalfox had
// already run). Here every known param name lands in the query
// (existing values kept), static assets stay out, shapes dedup.
func laneJ2DalfoxPool(inv discovery.Inventory, max int) []string {
	var urls []string
	for _, ep := range inv.Endpoints {
		if ep.Kind == "static" || discovery.IsStaticAsset(ep.Path) ||
			strings.HasPrefix(ep.Path, "/_next/image") ||
			strings.HasPrefix(ep.Path, "/_next/static/") ||
			len(ep.Params) == 0 || ep.URL == "" {
			continue
		}
		u, err := url.Parse(ep.URL)
		if err != nil || u.Host == "" {
			continue
		}
		q := u.Query()
		for _, p := range ep.Params {
			if q.Get(p) == "" {
				q.Set(p, "shikari")
			}
		}
		u.RawQuery = q.Encode()
		urls = append(urls, u.String())
	}
	return laneJ2ShapeDiverse(urls, max)
}
