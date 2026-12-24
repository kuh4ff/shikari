package spec

import (
	"testing"

	"shikari/discovery"
)

func TestBatch12OrderedPointsStarvationAndSensitive(t *testing.T) {
	var eps []discovery.Endpoint
	for i := 0; i < 10; i++ {
		eps = append(eps, discovery.Endpoint{Method: "GET", Path: "/p", URL: "https://x.test/p" + string(rune('a'+i)), Params: []string{"q"}})
	}
	eps = append(eps, discovery.Endpoint{Method: "GET", Path: "/dl", URL: "https://x.test/dl", Params: []string{"file"}})
	eps = append(eps, discovery.Endpoint{Method: "GET", Path: "/tok", URL: "https://x.test/tok", Params: []string{"token"}})
	eps = append(eps, discovery.Endpoint{Method: "POST", Path: "/post", URL: "https://x.test/post", Params: []string{"file"}})
	eps = append(eps, discovery.Endpoint{Method: "GET", Path: "/dl", URL: "https://x.test/dl", Params: []string{"file"}})
	pts, eligible := OrderedPoints(discovery.Inventory{Endpoints: eps}, 8, func(ep discovery.Endpoint) (string, bool, bool) {
		p, pref := PickParam(ep, []string{"file"})
		return p, pref, p != ""
	})
	if eligible != 11 || len(pts) != 8 {
		t.Fatalf("eligible=%d pts=%d want 11/8", eligible, len(pts))
	}
	if pts[0].Param != "file" {
		t.Fatalf("preferred file point must come first, got %+v", pts[0])
	}
	for _, pt := range pts {
		if pt.Param == "token" {
			t.Fatal("sensitive token param must never be picked")
		}
	}
	if !RobotsShape("User-agent: *\nDisallow: /") || RobotsShape("User-agent: docs") {
		t.Fatal("robots shape wrong")
	}
	if HasSegment("/managerial-blog", "admin", "manage") || !HasSegment("/admin/users", "admin") {
		t.Fatal("segment match wrong")
	}
}
