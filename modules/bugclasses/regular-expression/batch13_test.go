package regex

import "testing"

func TestBatch13RegexShapes(t *testing.T) {
	cases := []struct {
		name, body string
		want       int
	}{
		{"alternation nested", `const re = /(a|aa)+$/;`, 1},
		{"brace nested", `const re = /(a+){2,}$/;`, 1},
		{"division is not a literal", `var y = x /(a+)+/ 2;`, 0},
		{"escaped user regexp", `new RegExp(escapeRegExp(query))`, 0},
		{"tainted var regexp", "const q = new URLSearchParams(location.search).get('q'); new RegExp(q);", 1},
	}
	for _, tc := range cases {
		if got := findRiskyRegex(tc.body); len(got) != tc.want {
			t.Errorf("%s: want %d, got %v", tc.name, tc.want, got)
		}
	}
}
