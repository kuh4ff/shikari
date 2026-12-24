package uploadfiles

import (
	"testing"

	"shikari/discovery"
)

func TestBatch13UploadShapes(t *testing.T) {
	for _, p := range []string{"/uploaded-files", "/upload-guide", "/docs/upload"} {
		if ok, _ := isUploadEndpoint(discovery.Endpoint{Method: "GET", Path: p}); ok {
			t.Errorf("%s must not count as upload surface", p)
		}
	}
	ep := discovery.Endpoint{Method: "GET", Path: "/import", Forms: []discovery.Form{{Action: "/import", Method: "POST", Inputs: []string{"file"}}}}
	if ok, _ := isUploadEndpoint(ep); !ok {
		t.Error("import form with file input must count")
	}
	// Weak input name on a GET form is a text field until proven.
	ep2 := discovery.Endpoint{Method: "GET", Path: "/profile", Forms: []discovery.Form{{Action: "/profile", Method: "GET", Inputs: []string{"image"}}}}
	if ok, _ := isUploadEndpoint(ep2); ok {
		t.Error("image input on GET form must not count")
	}
}
