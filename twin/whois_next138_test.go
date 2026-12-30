package twin

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"
)

// NEXT138: twin whois server seeded twin.lab record de, taaki
// org.terms-known producer (whois org field) IP target par bhi
// scope-configured server se mint ho. Bahari registry 0.
func TestTwinWhoisSurfaceNext138(t *testing.T) {
	srv := New(0)
	addr, stop, err := srv.StartWhoisSurface(0)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("twin.lab\r\n")); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	sc := bufio.NewScanner(conn)
	for sc.Scan() {
		b.WriteString(sc.Text() + "\n")
	}
	out := b.String()
	for _, want := range []string{"Domain Name: TWIN.LAB", "Registrant Organization:", "Registrar:"} {
		if !strings.Contains(out, want) {
			t.Errorf("whois record missing %q:\n%s", want, out)
		}
	}
}
