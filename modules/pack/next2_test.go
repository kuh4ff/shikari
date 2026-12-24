package pack

import "testing"

// next2: GraphQL extraction depth (Relay persisted, Apollo
// anon, fragments, endpoints, escaped operationName).
func TestNext2GraphQLDepth(t *testing.T) {
	body := "fetch('/graphql',{body:JSON.stringify({doc_id:'1234567890abcdef',operationName:\"UserQuery\"})});" +
		"const q=gql`query { me { id } }`;" +
		"fragment UserBits on User { id name } " +
		"query GetUser($id:ID!){ user(id:$id){ ...UserBits } } " +
		"const x={\"operationName\":\"EscapedOp\",\"variables\":{}};" +
		"url:\"https://api.example.com/graphql/v1\""
	c := BuildJSCorpus([]JSChunk{{URL: "https://x/a.js", SHA256: "h1", Body: body}}, 1, 0, 0)
	contains := func(list []string, want string) bool {
		for _, v := range list {
			if v == want {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"UserQuery", "GetUser", "EscapedOp", "anonymous-query"} {
		if !contains(c.GraphQL, want) {
			t.Errorf("graphql ops %v missing %s", c.GraphQL, want)
		}
	}
	if !contains(c.Fragments, "UserBits") {
		t.Errorf("fragments %v missing UserBits", c.Fragments)
	}
	if !contains(c.GQLEndpts, "/graphql") || !contains(c.GQLEndpts, "https://api.example.com/graphql/v1") {
		t.Errorf("endpoints %v", c.GQLEndpts)
	}
	if !contains(c.Persisted, "1234567890abcdef") {
		t.Errorf("persisted %v", c.Persisted)
	}
}
