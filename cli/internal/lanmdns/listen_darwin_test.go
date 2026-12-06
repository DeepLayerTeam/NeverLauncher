//go:build darwin

package lanmdns

import (
	"net"
	"os"
	"syscall"
	"testing"
)

func TestDarwinMDNSSocketUsesJoinedMulticastInterface(t *testing.T) {
	if os.Getenv("LAUNCHER_LAN_E2E") != "1" {
		t.Skip("requires live LAN interface")
	}
	route, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353})
	if err != nil {
		t.Fatal(err)
	}
	source := route.LocalAddr().(*net.UDPAddr).IP
	route.Close()
	iface, err := interfaceForMulticastIP(source)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := listenMDNS(source, iface)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := setMulticastSender(conn, source); err != nil {
		t.Fatal(err)
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var index int
	var multicastSource [4]byte
	var optionErr error
	if err := raw.Control(func(fd uintptr) {
		index, optionErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF)
		if optionErr == nil {
			multicastSource, optionErr = syscall.GetsockoptInet4Addr(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if optionErr != nil {
		t.Fatal(optionErr)
	}
	if index != 0 {
		t.Fatalf("IP_BOUND_IF=%d, expected unscoped route", index)
	}
	if !net.IP(multicastSource[:]).Equal(source) {
		t.Fatalf("IP_MULTICAST_IF=%v, expected %v", net.IP(multicastSource[:]), source)
	}
	if conn.LocalAddr().(*net.UDPAddr).Port != 5353 {
		t.Fatal("mDNS socket must use source port 5353")
	}
}
