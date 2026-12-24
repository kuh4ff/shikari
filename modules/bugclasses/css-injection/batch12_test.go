package cssinj

import "testing"

func TestBatch12StyleAttrSpaces(t *testing.T) {
	if !reflectInCSSContext(`<div style = "color: SHIKARI-x">y</div>`, "SHIKARI-x") {
		t.Fatal("style = with spaces must count as CSS context")
	}
	if reflectInCSSContext(`<div style="color:red" title="SHIKARI-x">y</div>`, "SHIKARI-x") {
		t.Fatal("marker in a later attribute must not count")
	}
}
