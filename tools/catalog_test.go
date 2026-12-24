package tools

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeCatalog(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "catalog.json")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

const validEntry = `{"name":"subfinder","category":"subdomains","binary":"subfinder","method":"go","package":"github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"}`

func TestLoadCatalogValid(t *testing.T) {
	p := writeCatalog(t, `{"version":1,"generated":"2026-11-22","sources":[],"tools":[`+validEntry+`]}`)
	c, err := LoadCatalog(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Tools) != 1 || c.Tools[0].Name != "subfinder" {
		t.Fatalf("want 1 tool subfinder, got %+v", c.Tools)
	}
}

func TestLoadCatalogEmbedded(t *testing.T) {
	c, err := DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	// Pinned: the catalog holds 253 entries (plan/81 §C). The
	// integration-field removal (plan/82 §11c) rewrote
	// catalog.json entry by entry — this fails loudly if that
	// rewrite ever drops or duplicates one.
	if len(c.Tools) != 152 {
		t.Fatalf("embedded catalog has %d tools; want 152", len(c.Tools))
	}
}

// Old catalog files still carry the "integration" key (removed
// from the Tool struct, plan/82 §11c). The loader must keep
// loading them: unknown JSON fields are ignored, never an error.
func TestLoadCatalogIgnoresRemovedIntegrationField(t *testing.T) {
	p := writeCatalog(t, `{"version":1,"generated":"2026-11-22","sources":[],"tools":[`+validEntry+`,{"name":"z","category":"dns","binary":"z","method":"apt","package":"z","integration":"discover"}]}`)
	c, err := LoadCatalog(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Tools) != 2 {
		t.Fatalf("want 2 tools, got %d", len(c.Tools))
	}
}

func TestLoadCatalogBadMethod(t *testing.T) {
	p := writeCatalog(t, `{"version":1,"tools":[{"name":"x","category":"dns","binary":"x","method":"brew","package":"x"}]}`)
	_, err := LoadCatalog(p)
	if err == nil || !strings.Contains(err.Error(), `"x"`) || !strings.Contains(err.Error(), "brew") {
		t.Fatalf("want error naming entry x and method brew, got %v", err)
	}
}

func TestLoadCatalogBadCategory(t *testing.T) {
	p := writeCatalog(t, `{"version":1,"tools":[{"name":"y","category":"quantum","binary":"y","method":"apt","package":"y"}]}`)
	_, err := LoadCatalog(p)
	if err == nil || !strings.Contains(err.Error(), `"y"`) || !strings.Contains(err.Error(), "quantum") {
		t.Fatalf("want error naming entry y and category quantum, got %v", err)
	}
}

func TestLoadCatalogDuplicateName(t *testing.T) {
	p := writeCatalog(t, `{"version":1,"tools":[`+validEntry+`,`+validEntry+`]}`)
	_, err := LoadCatalog(p)
	if err == nil || !strings.Contains(err.Error(), "duplicate") || !strings.Contains(err.Error(), "subfinder") {
		t.Fatalf("want duplicate-name error for subfinder, got %v", err)
	}
}

func TestLoadCatalogMethodFields(t *testing.T) {
	cases := []struct {
		name  string
		entry string
		want  string
	}{
		{"go-no-package", `{"name":"a","category":"dns","binary":"a","method":"go"}`, "package"},
		{"release-no-repo", `{"name":"b","category":"dns","binary":"b","method":"github-release","asset":"x"}`, "repo"},
		{"release-no-asset", `{"name":"c","category":"dns","binary":"c","method":"github-release","repo":"o/r"}`, "asset"},
		{"apt-no-package", `{"name":"d","category":"ports","binary":"d","method":"apt"}`, "package"},
		{"pip-no-package", `{"name":"e","category":"misc","binary":"e","method":"pip"}`, "package"},
	}
	for _, tc := range cases {
		p := writeCatalog(t, `{"version":1,"tools":[`+tc.entry+`]}`)
		_, err := LoadCatalog(p)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want error mentioning %q, got %v", tc.name, tc.want, err)
		}
	}
}

func TestLoadCatalogBadVersion(t *testing.T) {
	p := writeCatalog(t, `{"version":99,"tools":[]}`)
	_, err := LoadCatalog(p)
	if err == nil || !strings.Contains(err.Error(), "version") {
		t.Fatalf("want version error, got %v", err)
	}
}
