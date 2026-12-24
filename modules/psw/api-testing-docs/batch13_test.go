package apidocs

import (
	"testing"

	"shikari/discovery"
)

func TestBatch13DocShapes(t *testing.T) {
	if detectDoc(`<html>Our openapi swagger paths guide</html>`) {
		t.Fatal("word mentions must not count as a document")
	}
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{{Path: "/users/123"}, {Path: "/api/search/"}}}
	body := `{"openapi":"3.0.0","paths":{"/users/{id}":{},"search":{},"api/search":{},"/admin/export":{},"note":"/fake/path"}}`
	hidden := hiddenPaths(body, inv)
	// /users/{id} templated-known, /api/search known; only
	// /admin/export hidden; "/fake/path" is not a paths key.
	if len(hidden) != 1 || hidden[0] != "/admin/export" {
		t.Fatalf("want [/admin/export], got %v", hidden)
	}
}
