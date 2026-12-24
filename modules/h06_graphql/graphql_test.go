package h06_graphql

import "testing"

func TestParseIntrospection(t *testing.T) {
	if _, _, _, ok := parseIntrospection(`{"errors":[{"message":"Cannot query field __schema; introspection disabled"}]}`); ok {
		t.Fatal("errors-only body must not parse as introspection")
	}
	qt, muts, types, ok := parseIntrospection(`{"data":{"__schema":{"queryType":{"name":"Query"},"mutationType":{"name":"Mutation","fields":[{"name":"deleteUser"}]},"types":[{"name":"User"}]}}}`)
	if !ok || qt != "Query" || len(muts) != 1 || len(types) != 1 {
		t.Fatalf("qt=%q muts=%v types=%v ok=%v", qt, muts, types, ok)
	}
	if !typenameOK(`{"data":{"__typename":"Query"}}`) || typenameOK(`{"errors":[]}`) {
		t.Fatal("typename check")
	}
}
