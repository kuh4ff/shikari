package discovery

import "testing"

// Lane B (0.160 surface collapse): sitemap <loc> rows and
// robots paths were dropped by the old line-startswith-http scan.
func TestExtractRobotsSitemapURLs(t *testing.T) {
	sitemap := `<?xml version="1.0"?><urlset>
<url><loc>https://example.com/about</loc></url>
<url><loc>https://example.com/search?q=1</loc></url></urlset>`
	got := ExtractRobotsSitemapURLs("https://example.com/", sitemap)
	if len(got) != 2 || got[0] != "https://example.com/about" {
		t.Fatalf("sitemap loc extraction: %v", got)
	}
	robots := "User-agent: *\nDisallow: /admin/\nAllow: /public\nSitemap: https://example.com/sitemap.xml\nDisallow: /*.json$\n"
	got = ExtractRobotsSitemapURLs("https://example.com/", robots)
	want := map[string]bool{
		"https://example.com/admin/":      true,
		"https://example.com/public":      true,
		"https://example.com/sitemap.xml": true,
	}
	if len(got) != len(want) {
		t.Fatalf("robots extraction: %v", got)
	}
	for _, u := range got {
		if !want[u] {
			t.Fatalf("unexpected robots URL %q in %v", u, got)
		}
	}
}
