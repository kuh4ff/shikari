package provision

import (
	"path/filepath"
	"strings"
	"testing"
)

// NEXT113: pinned nuclei-templates archive ka wordpress plugin
// detect template 10,079,081 bytes hai; purana 4 MiB per-file cap
// provision fetch ko hamesha refuse karta tha (live saboot
// 28 Dec 2026). Cap ab 16 MiB hai, total cap waisa hi.
func TestNext113TemplateCapFitsPinnedArchive(t *testing.T) {
	if maxTemplateBytes < 10079081 {
		t.Fatalf("maxTemplateBytes %d < pinned largest template 10079081", maxTemplateBytes)
	}
	big := "id: wordpress-plugin-detect\n" + strings.Repeat("# pad\n", (5<<20)/6)
	archive := fixtureArchive(t, map[string]string{
		"LICENSE.md": "MIT\n",
		"http/technologies/wordpress/plugins/wordpress-plugin-detect.yaml": big,
	})
	dest := filepath.Join(t.TempDir(), "tmpl")
	files, ids, _, err := extractTemplates(archive, dest)
	if err != nil {
		t.Fatalf("extract >4MiB pinned-size template: %v", err)
	}
	if files != 2 || ids != 1 {
		t.Fatalf("files=%d ids=%d, want 2/1", files, ids)
	}
	// Cap se bada ab bhi refuse (fail-closed waisa hi).
	huge := "id: huge\n" + strings.Repeat("# pad\n", (17<<20)/6)
	archive2 := fixtureArchive(t, map[string]string{"http/huge.yaml": huge})
	if _, _, _, err := extractTemplates(archive2, filepath.Join(t.TempDir(), "t2")); err == nil {
		t.Fatalf("template above 16MiB cap extracted")
	}
}
