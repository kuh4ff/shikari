package graphqlcsrf

import (
	"testing"

	"shikari/discovery"
)

func TestBatch15GraphQLShapes(t *testing.T) {
	if isGraphQL(discovery.Endpoint{Path: "/graphql-docs"}) {
		t.Fatal("docs slug is not GraphQL")
	}
	if !isGraphQL(discovery.Endpoint{Path: "/api/graphql"}) {
		t.Fatal("/api/graphql must match")
	}
	if detectGraphQLGET(200, `{"errors":[{"message":"data missing"}]}`) {
		t.Fatal("error body containing data must not fire")
	}
	if detectGraphQLGET(200, `<html>"data"</html>`) {
		t.Fatal("HTML must not fire")
	}
	if !detectGraphQLGET(200, `{"data":{"__typename":"Query"}}`) {
		t.Fatal("typename answer must fire")
	}
}
