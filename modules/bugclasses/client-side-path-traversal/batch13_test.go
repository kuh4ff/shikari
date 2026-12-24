package pathtraversal

import "testing"

func TestBatch13SinkShapes(t *testing.T) {
	cases := []struct {
		name, chunk string
		want        int
	}{
		{"window.open is not XHR", `window.open("/files/" + location.search);`, 0},
		{"modal open is not XHR", `modal.open("/x/" + params.id);`, 0},
		{"concat in body options, constant URL", `fetch("/api/save", {method:"POST", body: "q=" + location.search});`, 0},
		{"static template var is not a source", "fetch(`/api/${version}/list`);", 0},
		{"searchBox substring is not a source", `fetch("/api/" + searchBox.value);`, 0},
		{"tainted var flow", "const id = useParams().id; fetch('/api/files/' + id);", 1},
		{"destructured route param", "const {slug} = useParams(); fetch(`/api/${slug}`);", 1},
		{"multiline fetch", "fetch(\n  \"/api/files/\" +\n  location.hash\n);", 1},
	}
	for _, tc := range cases {
		if got := findPathTraversalSinks(tc.chunk); len(got) != tc.want {
			t.Errorf("%s: want %d, got %v", tc.name, tc.want, got)
		}
	}
	// Dedup: same sink twice mints once.
	dup := `fetch("/api/" + location.search); fetch("/api/" + location.search);`
	if got := findPathTraversalSinks(dup); len(got) != 1 {
		t.Errorf("want deduped 1 sink, got %v", got)
	}
}
