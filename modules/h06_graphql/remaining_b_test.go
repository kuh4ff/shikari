package h06_graphql

import "testing"

func TestRemainingBIdFieldsAndSuggestions(t *testing.T) {
	body := `{"data":{"__schema":{"queryType":{"name":"Query","fields":[{"name":"user","args":[{"name":"id"}]},{"name":"node","args":[{"name":"id"}]},{"name":"me","args":[]}]},"mutationType":{"name":"Mutation","fields":[{"name":"deleteUser"}]},"types":[{"name":"User"}]}}}`
	_, _, _, idFields, ok := parseIntrospectionFull(body)
	if !ok || len(idFields) != 2 {
		t.Fatalf("want 2 id fields, got %v ok=%v", idFields, ok)
	}
	sugg := suggestionLeak(`{"errors":[{"message":"Cannot query field \"usr\". Did you mean \"user\"?"}]}`)
	if len(sugg) != 1 {
		t.Fatalf("suggestion leak missed: %v", sugg)
	}
}
