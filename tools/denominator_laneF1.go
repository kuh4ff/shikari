package tools

import "fmt"

// Denominator split (lane E4/F1, 20 Dec 2026; delete-catalog
// 22 Dec 2026: 244-92=152): 152 is the catalog size, never
// the hunt denominator. A normal web hunt denominator is the
// 111 web-pipeline tools (next9 26 Dec: cewl offline->
// web-pipeline, live spider hai); 41 are non-web by design
// (catalog-only 14 + offline-analysis 14 + network 13 +
// wireless 0), and the
// linux-only web gap is 17 (unchanged).
// Executed counts must be stated against 111 with the split.
const (
	CatalogToolsTotal   = 152
	WebPipelineTools    = 111
	NonWebByDesignTools = 41
	LinuxOnlyWebGap     = 17
)

// DenominatorHeadline renders executed against the honest
// web-pipeline denominator with the split named.
func DenominatorHeadline(executed int) string {
	return fmt.Sprintf("%d/%d web-pipeline executed, %d non-web by design, linux-only web gap %d (catalog %d)",
		executed, WebPipelineTools, NonWebByDesignTools, LinuxOnlyWebGap, CatalogToolsTotal)
}
