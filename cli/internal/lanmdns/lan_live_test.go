package lanmdns

import (
	"context"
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
	if _, err := interfaceForMulticastIP(source); err != nil {
		t.Fatal(err)
	}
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
	url, err := ValidatePublishAddress(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	port := 0
	if _, err := fmt.Sscan(url.Port(), &port); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	published := make(chan error, 1)
	go func() { published <- Publish(ctx, "NL429_Integration", port, pin, net.ParseIP(host)) }()
	time.Sleep(300 * time.Millisecond)
	entries, err := Discover(ctx, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if strings.EqualFold(e.Instance, "NL429_Integration") && e.Address == host && e.Port == port && e.Fingerprint == pin {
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
}
