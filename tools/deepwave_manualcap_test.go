package tools

import "testing"

// Deepwave: manual panel output cap was applied after
// CombinedOutput loaded everything into RAM.
func TestDeepwaveCappedBuffer(t *testing.T) {
	b := &cappedBuffer{cap: 10}
	n, err := b.Write([]byte("0123456789ABCDEF"))
	if err != nil || n != 16 {
		t.Fatalf("write n=%d err=%v (child must never block)", n, err)
	}
	if got := string(b.Bytes()); got != "0123456789" {
		t.Fatalf("capped bytes = %q", got)
	}
	n, _ = b.Write([]byte("more"))
	if n != 4 || len(b.Bytes()) != 10 {
		t.Fatalf("overflow write n=%d len=%d", n, len(b.Bytes()))
	}
}
