//go:build darwin

package lanmdns

import (
	"context"
	"errors"
	"net"
	"syscall"
)

// Darwin's BSD UDP stack shares port 5353 with mDNSResponder. Bind the
// wildcard address rather than using the multicast destination as the local
// address, and explicitly join the selected interface. SO_REUSEPORT must be
// set before bind; otherwise another local mDNS listener can prevent startup.
func listenMDNS(source net.IP, iface *net.Interface) (*net.UDPConn, error) {
	ip := source.To4()
	if ip == nil || iface == nil || iface.Index <= 0 {
		return nil, errors.New("mDNS requires an IPv4 multicast interface")
	}
	config := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var optionErr error
		if err := raw.Control(func(fd uintptr) {
			optionErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			if optionErr == nil {
				optionErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEPORT, 1)
			}
			// BSD may resolve 224.0.0.251 using a different routing scope
			// (e.g. a VPN/virtual interface). Scope the actual UDP socket to
			// the same interface as membership and IP_MULTICAST_IF.
			if optionErr == nil {
				optionErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF, iface.Index)
			}
		}); err != nil {
			return err
		}
		return optionErr
	}}
	pc, err := config.ListenPacket(context.Background(), "udp4", "0.0.0.0:5353")
	if err != nil {
		return nil, err
	}
	conn := pc.(*net.UDPConn)
	membership := syscall.IPMreq{Multiaddr: [4]byte{224, 0, 0, 251}}
	copy(membership.Interface[:], ip)
	raw, err := conn.SyscallConn()
	if err == nil {
		var optionErr error
		err = raw.Control(func(fd uintptr) {
			optionErr = syscall.SetsockoptIPMreq(int(fd), syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, &membership)
		})
		if err == nil {
			err = optionErr
		}
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}
