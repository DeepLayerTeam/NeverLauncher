//go:build !windows

package discordrpc

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

type unixTestListener struct{ net.Listener }

func (l unixTestListener) Accept() (testIPCConn, error) { return l.Listener.Accept() }
func newTestIPCListener(t *testing.T, _ int) (testIPCListener, []string) {
	t.Helper()
	// Darwin sockaddr_un.sun_path is only 104 bytes. The per-test TMPDIR
	// includes the full test name and may exceed that limit. Use a short,
	// private directory (MkdirTemp creates it with mode 0700).
	dir, err := os.MkdirTemp("/tmp", "nl-ipc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	path := filepath.Join(dir, "discord-ipc-0")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return unixTestListener{l}, []string{path}
}
