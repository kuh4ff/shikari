//go:build linux || darwin

package twin

// NEXT129: restricted sandboxes refuse unconnected UDP
// sendto (operation not permitted, lab-proven) while
// connected UDP works, and disconnecting a connected
// listen socket does not restore it there. So the listen
// socket binds with SO_REUSEPORT and each reply goes out
// on a short-lived connected socket bound to the same
// server address -- source address stays the DNS server,
// the listen socket never connects. On a normal host this
// is merely a few extra syscalls per query.

import (
	"context"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func twinDNSReuseControl(network, address string, c syscall.RawConn) error {
	return c.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
		_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
	})
}

func twinDNSListenUDP(addr string) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: twinDNSReuseControl}
	pc, err := lc.ListenPacket(context.Background(), "udp", addr)
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

func twinDNSReplyUDP(pc *net.UDPConn, remote *net.UDPAddr, out []byte) error {
	d := net.Dialer{LocalAddr: pc.LocalAddr(), Control: twinDNSReuseControl}
	conn, err := d.DialContext(context.Background(), "udp", remote.String())
	if err != nil {
		_, werr := pc.WriteToUDP(out, remote)
		return werr
	}
	defer conn.Close()
	_, err = conn.Write(out)
	return err
}
