package discovery

import (
	"reflect"
	"testing"
)

func TestExtractForms(t *testing.T) {
	html := `<html><body>
<form action="/search" method="get">
  <input name="q" type="text"><input name="tab"><select name="sort"><option>1</option></select>
</form>
<form action="/login" method="POST">
  <input name="email" type="email"><input name="password" type="password">
  <input name="email">
</form>
<form><textarea name="msg"></textarea></form>
<form action="/empty"></form>
</body></html>`
	got := ExtractForms(html)
	if len(got) != 4 {
		t.Fatalf("want 4 forms, got %d: %+v", len(got), got)
	}
	if got[0].Action != "/search" || got[0].Method != "GET" {
		t.Fatalf("form 0 wrong: %+v", got[0])
	}
	if !reflect.DeepEqual(got[0].Inputs, []string{"q", "tab", "sort"}) {
		t.Fatalf("form 0 inputs wrong: %v", got[0].Inputs)
	}
	if got[1].Method != "POST" || !reflect.DeepEqual(got[1].Inputs, []string{"email", "password"}) {
		t.Fatalf("form 1 wrong (dedup + POST): %+v", got[1])
	}
	if got[2].Action != "" || got[2].Method != "GET" || len(got[2].Inputs) != 1 {
		t.Fatalf("form 2 wrong (defaults): %+v", got[2])
	}
	if len(got[3].Inputs) != 0 {
		t.Fatalf("form 3 wrong (no inputs): %+v", got[3])
	}
}

// Nameless React inputs (plan/50): the Escrower login form's
// fields carry type + placeholder but no name — they are still
// parameters, recorded by type. Buttons and checkboxes are not.
func TestExtractFormsNamelessInputs(t *testing.T) {
	html := `<form>
  <input type="email" placeholder="you@company.com">
  <input type="password" placeholder="••••••••">
  <input type="checkbox"><input type="submit" value="Login">
</form>`
	got := ExtractForms(html)
	if len(got) != 1 {
		t.Fatalf("want 1 form, got %+v", got)
	}
	if !reflect.DeepEqual(got[0].Inputs, []string{"email", "password"}) {
		t.Fatalf("want [email password], got %v", got[0].Inputs)
	}
}

func TestExtractFormsNone(t *testing.T) {
	if got := ExtractForms(`<html><body><p>no forms here</p></body></html>`); len(got) != 0 {
		t.Fatalf("want 0 forms, got %+v", got)
	}
}

func TestMergeParams(t *testing.T) {
	got := MergeParams([]string{"a", "b"}, []string{"b", "c", "a", "d"})
	if !reflect.DeepEqual(got, []string{"a", "b", "c", "d"}) {
		t.Fatalf("want [a b c d], got %v", got)
	}
}

func TestInjectablePoints(t *testing.T) {
	ep := Endpoint{
		Params: []string{"q", "tab"},
		Forms: []Form{
			{Method: "GET", Inputs: []string{"s", "page"}},
			{Method: "POST", Inputs: []string{"email", "password"}},
		},
	}
	if n := InjectablePoints(ep); n != 4 {
		t.Fatalf("want 4 GET injectable points (POST excluded), got %d", n)
	}
}
