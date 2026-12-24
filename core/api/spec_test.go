// spec_test.go - OpenAPI/Swagger discovery + parsing tests.
package api

import (
	"testing"

	"shikari/core/intercept"
)

func TestParseSpecFieldNames(t *testing.T) {
	doc := `{
		"openapi": "3.0.0",
		"paths": {
			"/api/users": {
				"post": {"requestBody": {"content": {"application/json": {"schema": {"properties": {"name": {"type": "string"}, "role": {"type": "string"}, "address": {"type": "object", "properties": {"city": {"type": "string"}}}}}}}}},
				"get": {"responses": {}}
			},
			"/api/orders": {
				"put": {"requestBody": {"content": {"application/json": {"schema": {"properties": {"price": {"type": "number"}}}}}}}
			}
		},
		"components": {"schemas": {"User": {"properties": {"verified": {"type": "boolean"}}}}}
	}`
	got := parseSpecFieldNames([]byte(doc))
	// Deterministic order: paths sorted (/api/orders before
	// /api/users), properties sorted within each schema.
	want := []string{"price", "address", "address.city", "name", "role", "verified"}
	if len(got) != len(want) {
		t.Fatalf("parseSpecFieldNames = %v, want %v", got, want)
	}
	for i, w := range want {
		if got[i] != w {
			t.Fatalf("parseSpecFieldNames[%d] = %q, want %q (full: %v)", i, got[i], w, got)
		}
	}
}

func TestParseSpecFieldNamesSwaggerDefinitions(t *testing.T) {
	doc := `{
		"swagger": "2.0",
		"paths": {"/api/x": {"post": {"parameters": []}}},
		"definitions": {"Account": {"properties": {"accountBalance": {"type": "number"}, "is_admin": {"type": "boolean"}}}}
	}`
	got := parseSpecFieldNames([]byte(doc))
	for _, want := range []string{"accountBalance", "is_admin"} {
		found := false
		for _, g := range got {
			if g == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("parseSpecFieldNames = %v, want %q (Swagger definitions)", got, want)
		}
	}
}

func TestParseSpecFieldNamesInvalid(t *testing.T) {
	if got := parseSpecFieldNames([]byte("{not json")); len(got) != 0 {
		t.Fatalf("invalid spec parsed as %v, want empty", got)
	}
	if got := parseSpecFieldNames([]byte(`{"openapi":"3.0.0"}`)); len(got) != 0 {
		t.Fatalf("spec without paths parsed as %v, want empty", got)
	}
}

func TestDiscoverSpecURLs(t *testing.T) {
	recs := []*intercept.RecordedRequest{
		{URL: "https://b.example.com/api/a", Host: "b.example.com", Path: "/api/a"},
		{URL: "https://a.example.com/graphql", Host: "a.example.com", Path: "/graphql"},
		{URL: "https://a.example.com/swagger.json", Host: "a.example.com", Path: "/swagger.json"},
	}
	got := discoverSpecURLs(recs)
	// Sorted hosts: a.example.com first, then b.example.com.
	// The traffic URL (a.example.com/swagger.json) dedups
	// against the known-path URL for the same host, so it
	// appears once, last.
	if len(got) != 6 {
		t.Fatalf("discoverSpecURLs = %v, want 6 URLs", got)
	}
	if got[0] != "https://a.example.com/openapi.json" || got[1] != "https://a.example.com/v2/api-docs" {
		t.Fatalf("discoverSpecURLs host order wrong: %v", got)
	}
	if got[5] != "https://a.example.com/swagger.json" {
		t.Fatalf("traffic spec URL not last: %v", got)
	}
}

func TestResponseFieldNames(t *testing.T) {
	got := responseFieldNames(`{"id":1,"name":"x","nested":{"role":"admin"},"tags":["a"]}`)
	for _, want := range []string{"id", "name", "nested", "role", "tags"} {
		found := false
		for _, g := range got {
			if g == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("responseFieldNames = %v, want key %q", got, want)
		}
	}
	// Values are never returned as field names.
	for _, g := range got {
		if g == "x" || g == "admin" || g == "a" {
			t.Fatalf("responseFieldNames leaked a value as a field: %q in %v", g, got)
		}
	}
	if got := responseFieldNames(`not json`); len(got) != 0 {
		t.Fatalf("non-JSON body gave %v, want empty", got)
	}
	if got := responseFieldNames(`{"id":1.5}`); len(got) != 1 || got[0] != "id" {
		t.Fatalf("float64 id body gave %v, want [id]", got)
	}
}
