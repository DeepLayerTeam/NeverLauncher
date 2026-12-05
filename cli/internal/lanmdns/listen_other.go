//go:build !darwin

package lanmdns

import "net"

func listenMDNS(_ net.IP, iface *net.Interface) (*net.UDPConn, error) {
	return net.ListenMulticastUDP("udp4", iface, &net.UDPAddr{IP: net.ParseIP("224.0.0.251"), Port: 5353})
}
