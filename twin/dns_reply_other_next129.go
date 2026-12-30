//go:build !linux && !darwin

package twin

import "net"

// NEXT129: plain UDP listen/reply (Windows twin). The
// unix build uses SO_REUSEPORT + connected reply sockets
// because restricted sandboxes refuse unconnected
// sendto there; Windows has no such policy.
func twinDNSListenUDP(addr string) (*net.UDPConn, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	return net.ListenUDP("udp", ua)
}

func twinDNSReplyUDP(pc *net.UDPConn, remote *net.UDPAddr, out []byte) error {
	_, err := pc.WriteToUDP(out, remote)
	return err
}
