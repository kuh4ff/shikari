package zipslip

import (
	"testing"

	"shikari/discovery"
)

func TestBatch13ZipShapes(t *testing.T) {
	if ok, _ := isZipUploadEndpoint(discovery.Endpoint{Method: "POST", Path: "/zip-code/upload"}); ok {
		t.Error("zip-code upload must not count")
	}
	if ok, _ := isZipUploadEndpoint(discovery.Endpoint{Method: "POST", Path: "/api/unzip/archive"}); !ok {
		t.Error("unzip/archive extract surface must count")
	}
	if ok, _ := isZipUploadEndpoint(discovery.Endpoint{Method: "POST", Path: "/upload/tar"}); !ok {
		t.Error("tar upload must count")
	}
}
