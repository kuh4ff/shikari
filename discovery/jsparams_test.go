package discovery

import (
	"reflect"
	"strings"
	"testing"

	"shikari/core"
)

func TestExtractJSParams(t *testing.T) {
	chunk := `
const name = searchParams.get("name");
const other = searchParams.get('tab');
fetch("/api/search?q=" + q);
const u = "/api/v1/items?page=2&sort=asc";
const tpl = ` + "`/api/lookup?id=${id}&mode=full`" + `;
const third = "https://www.google.com/recaptcha/enterprise.js?render=KEY";
const ternary = x ? y : z;
const notURL = "foo?bar=baz";
const ws = ` + "`${base}/ws/${id}?token=${tok}`" + `;
`
	got := ExtractJSParams(chunk)
	want := []JSParam{
		{URL: "", Param: "name"},
		{URL: "", Param: "tab"},
		{URL: "/api/search?q=", Param: "q"},
		{URL: "/api/v1/items?page=2&sort=asc", Param: "page"},
		{URL: "/api/v1/items?page=2&sort=asc", Param: "sort"},
		{URL: "/api/lookup?id=X&mode=full", Param: "id"},
		{URL: "/api/lookup?id=X&mode=full", Param: "mode"},
		{URL: "https://www.google.com/recaptcha/enterprise.js?render=KEY", Param: "render"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("want %+v, got %+v", want, got)
	}
}

func TestExtractJSParamsNone(t *testing.T) {
	if got := ExtractJSParams(`const a = 1; const b = x ? y : z;`); len(got) != 0 {
		t.Fatalf("want no params, got %+v", got)
	}
}

// Regression (Wave 7 live run): a long quoted string that merely
// CONTAINS "://" (an XML namespace inside a React error message) and
// a "?" must not be treated as a URL — it produced a garbage
// endpoint with params "8", "o", "p", "10", "t", "l", "5" on the
// live target before the URL-start + length guards.
func TestExtractJSParamsLongStringNotURL(t *testing.T) {
	chunk := `e.setAttributeNS("http://www.w3.org/1999/xlink","xlink:href",n);break;case"xlinkActuate":ti(e,"http://www.w3.org/1999/xlink","xlink:actuate",r);if("function"==typeof a&&("formAction"===n?("input"!==t&&cn(e,t,"name",l.name,l,null)):(cn(e,t,"encType",l.encType,l,null)));var s="` + strings.Repeat("x", 3000) + `?8=o&p=10";`
	if got := ExtractJSParams(chunk); len(got) != 0 {
		t.Fatalf("want no params from a long non-URL string, got %+v", got)
	}
}

func TestAttachJSParam(t *testing.T) {
	scope := &core.Scope{Target: "kuashal.tech", InScope: []string{"kuashal.tech", "www.kuashal.tech"}}
	inv := Inventory{Target: "kuashal.tech"}
	inv.Endpoints = append(inv.Endpoints, Endpoint{Subdomain: "kuashal.tech", Method: "GET", Path: "/api/v1", URL: "https://kuashal.tech/api/v1"})
	// Merges into the existing endpoint.
	AttachJSParam(&inv, scope, "https://kuashal.tech/_next/static/chunks/a.js", "/api/v1?token=X", "token")
	if !reflect.DeepEqual(inv.Endpoints[0].Params, []string{"token"}) {
		t.Fatalf("want [token] on /api/v1, got %v", inv.Endpoints[0].Params)
	}
	// Adds a new endpoint for an unknown in-scope path.
	AttachJSParam(&inv, scope, "https://kuashal.tech/_next/static/chunks/a.js", "/api/search?q=X", "q")
	if len(inv.Endpoints) != 2 || inv.Endpoints[1].Path != "/api/search" || inv.Endpoints[1].Source != "js-param" {
		t.Fatalf("want a new /api/search endpoint, got %+v", inv.Endpoints)
	}
	// Out-of-scope host is dropped.
	AttachJSParam(&inv, scope, "https://kuashal.tech/_next/static/chunks/a.js", "https://www.google.com/recaptcha/enterprise.js?render=X", "render")
	if len(inv.Endpoints) != 2 {
		t.Fatalf("want out-of-scope dropped, got %d endpoints", len(inv.Endpoints))
	}
	// Dedup: same param twice stays once.
	AttachJSParam(&inv, scope, "https://kuashal.tech/_next/static/chunks/a.js", "/api/v1?token=Y", "token")
	if len(inv.Endpoints[0].Params) != 1 {
		t.Fatalf("want deduped params, got %v", inv.Endpoints[0].Params)
	}
}

func TestAttachPageParam(t *testing.T) {
	inv := Inventory{Target: "kuashal.tech"}
	inv.Endpoints = append(inv.Endpoints, Endpoint{Subdomain: "kuashal.tech", Method: "GET", Path: "/", URL: "https://kuashal.tech/"})
	AttachPageParam(&inv, "tab")
	if !reflect.DeepEqual(inv.Endpoints[0].Params, []string{"tab"}) {
		t.Fatalf("want [tab] on /, got %v", inv.Endpoints[0].Params)
	}
	// No "/" row: no-op, no crash.
	empty := Inventory{Target: "kuashal.tech"}
	AttachPageParam(&empty, "tab")
	if len(empty.Endpoints) != 0 {
		t.Fatalf("want no endpoints added, got %+v", empty.Endpoints)
	}
}
