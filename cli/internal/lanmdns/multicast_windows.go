package lanmdns

import (
	"errors"
	"net"
	"syscall"
)

func setMulticastSender(conn *net.UDPConn, source net.IP) error {
	ip := source.To4()
	if ip == nil {
		return errors.New("mDNS requires an IPv4 multicast source")
	}
	var addr [4]byte
	copy(addr[:], ip)
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var optionErr error
	if err = raw.Control(func(fd uintptr) {
		optionErr = syscall.SetsockoptInet4Addr(syscall.Handle(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, addr)
		if optionErr == nil {
			optionErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 1)
		}
		if optionErr == nil {
			optionErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, 255)
		}
	}); err != nil {
		return err
	}
	return optionErr
}
