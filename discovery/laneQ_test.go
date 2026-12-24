package discovery

import "testing"

// Lane Q: cariddi cap discover window se chhota, gospider se bada
// ya barabar - crawl coverage bina hunt late kiye.
func TestLaneQCariddiTimeoutCap(t *testing.T) {
	if cariddiTimeoutSec >= crawlTimeoutSec {
		t.Errorf("cariddi %ds must be < crawl %ds", cariddiTimeoutSec, crawlTimeoutSec)
	}
	if cariddiTimeoutSec < 60 {
		t.Errorf("cariddi %ds too small for JS crawl yield", cariddiTimeoutSec)
	}
}
