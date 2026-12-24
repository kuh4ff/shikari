package discovery

import "testing"

// next2: gospider bounded tighter than the shared crawl
// timeout so it cannot eat the essential window.
func TestNext2GospiderTimeoutBound(t *testing.T) {
	if gospiderTimeoutSec >= crawlTimeoutSec {
		t.Errorf("gospider %ds must be < crawl %ds", gospiderTimeoutSec, crawlTimeoutSec)
	}
}
