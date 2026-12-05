package lanmdns

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// Выполняйте в реальной LAN с поддержкой multicast и LAUNCHER_LAN_E2E=1. Публикуется
// настоящий TLS endpoint через UDP multicast, находится его объявление DNS-SD и
// проверяется НЕЗАВИСИМО полученный конечный сертификат.
func TestLiveLANPublishDiscoverAndPinnedTLS0429(t *testing.T) {
	if os.Getenv("LAUNCHER_LAN_E2E") != "1" {
		t.Skip("Требуется реальная многоадресная рассылка в локальной сети: LAUNCHER_LAN_E2E=1")
	}
	// Use the OS-selected multicast route, not the first adapter, which may
	// be an unrelated virtual network. Still require real UDP and TLS.
	route, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP("224.0.0.251"), Port: 5353})
	if err != nil {
		t.Fatal(err)
	}
	source := route.LocalAddr().(*net.UDPAddr).IP
	route.Close()
	iface, err := interfaceForMulticastIP(source)
	if err != nil {
		t.Fatal(err)
	}
	t.Log("LAN_STAGE=route-ready")
	host := source.String()
	listener, err := net.Listen("tcp4", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	server.Listener.Close()
	server.Listener = listener
	server.StartTLS()
	defer server.Close()
	hash := sha256.Sum256(server.TLS.Certificates[0].Certificate[0])
	pin := hex.EncodeToString(hash[:])
	if err := VerifyTLS(context.Background(), server.URL, pin); err != nil {
		t.Fatalf("Ошибка проверки закреплённого конечного TLS-сертификата: %v", err)
	}
	t.Log("LAN_STAGE=tls-pin-verified")
	url, err := ValidatePublishAddress(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	port := 0
	if _, err := fmt.Sscan(url.Port(), &port); err != nil {
		t.Fatal(err)
	}
	// Independently receive the publisher's datagrams on the multicast group.
	// Assert the RFC 6762 source port instead of accepting an ephemeral sender.
	probe, err := listenMDNS(source, iface)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	nonce := make([]byte, 6)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	instance := "NL429_" + hex.EncodeToString(nonce)
	t.Log("LAN_STAGE=multicast-joined")
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	published := make(chan error, 1)
	go func() { published <- Publish(ctx, instance, port, pin, net.ParseIP(host)) }()
	// Observe an actual announcement before starting discovery: no fixed sleep.
	if err := probe.SetReadDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, maxMessage)
	for {
		n, peer, err := probe.ReadFromUDP(buf)
		if err != nil {
			select {
			case publishErr := <-published:
				t.Log("LAN_STAGE=publisher-stopped")
				t.Fatalf("Publisher stopped: %v", publishErr)
			default:
			}
			t.Log("LAN_STAGE=announcement-timeout")
			t.Fatalf("No real multicast announcement: %v", err)
		}
		entries, err := ParseAdvertisement(buf[:n])
		if err != nil {
			continue
		}
		observed := false
		for _, e := range entries {
			if strings.EqualFold(e.Instance, instance) && e.Port == port && e.Fingerprint == pin && e.Address == host {
				if peer.Port != 5353 {
					t.Fatalf("mDNS response uses incorrect source port: %d", peer.Port)
				}
				observed = true
				break
			}
		}
		if observed {
			break
		}
	}
	t.Log("LAN_STAGE=announcement-observed")
	entries, err := Discover(ctx, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if strings.EqualFold(e.Instance, instance) && e.Address == host && e.Port == port && e.Fingerprint == pin {
			if e.Verified {
				t.Fatal("Одного mDNS недостаточно для подтверждения обнаружения узла")
			}
			found = true
		}
	}
	cancel()
	if err := <-published; err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatalf("Среди ответов %v не найден действительный многоадресный ответ DNS-SD", entries)
	}
	t.Log("LAN_STAGE=discovery-verified")
}
