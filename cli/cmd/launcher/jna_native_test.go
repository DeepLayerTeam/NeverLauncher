package main

import (
	"archive/zip"
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func jnaELF(machine elf.Machine) []byte {
	raw := make([]byte, 64)
	copy(raw, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	binary.LittleEndian.PutUint16(raw[16:], uint16(elf.ET_DYN))
	binary.LittleEndian.PutUint16(raw[18:], uint16(machine))
	binary.LittleEndian.PutUint32(raw[20:], 1)
	binary.LittleEndian.PutUint16(raw[52:], 64)
	return raw
}

type jnaTestEntry struct {
	name string
	data []byte
}

func jnaJar(t *testing.T, entries []jnaTestEntry) string {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for _, entry := range entries {
		w, err := z.Create(entry.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write(entry.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "jna.jar")
	if err := os.WriteFile(file, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	return file
}
func TestLinuxJNAVerifiedNativeMaterialization(t *testing.T) {
	entries := []jnaTestEntry{{"com/sun/jna/linux-x86-64/libjnidispatch.so", jnaELF(elf.EM_X86_64)}, {"com/sun/jna/linux-aarch64/libjnidispatch.so", jnaELF(elf.EM_AARCH64)}, {"com/sun/jna/Native.class", []byte("class")}}
	jar := jnaJar(t, entries)
	for i, arch := range []string{"x86_64", "aarch64"} {
		t.Run(arch, func(t *testing.T) {
			root := t.TempDir()
			rel, err := materializeLinuxJNA(jar, root, "5.14.0", arch)
			if err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
			if err != nil || !bytes.Equal(got, entries[i].data) {
				t.Fatalf("wrong native: %v", err)
			}
			if rel != "jna/5.14.0/libjnidispatch.so" {
				t.Fatal(rel)
			}
			if _, err = materializeLinuxJNA(jar, root, "5.14.0", arch); err == nil {
				t.Fatal("collision accepted")
			}
		})
	}
}
func TestLinuxJNARejectsMissingWrongArchAndDuplicates(t *testing.T) {
	name := "com/sun/jna/linux-x86-64/libjnidispatch.so"
	for _, entries := range [][]jnaTestEntry{{}, {{name, jnaELF(elf.EM_AARCH64)}}, {{name, jnaELF(elf.EM_X86_64)}, {name, jnaELF(elf.EM_X86_64)}}} {
		root := t.TempDir()
		if _, err := materializeLinuxJNA(jnaJar(t, entries), root, "5.14.0", "x86_64"); err == nil {
			t.Fatal("untrusted resource accepted")
		}
		if _, err := os.Stat(filepath.Join(root, "jna")); !os.IsNotExist(err) {
			t.Fatal("invalid resource published")
		}
	}
}
func TestLinuxJNAVersionExactCoordinate(t *testing.T) {
	for _, p := range []string{"libraries/net/java/dev/jna/jna-platform/5.14.0/jna-platform-5.14.0.jar", "libraries/net/java/dev/jna/jna/5.14.0/jna-5.15.0.jar", "libraries/net/java/dev/jna/jna/../jna-5.14.0.jar"} {
		if linuxJNAVersion(p) != "" {
			t.Fatal(p)
		}
	}
	if linuxJNAVersion("libraries/net/java/dev/jna/jna/5.14.0/jna-5.14.0.jar") != "5.14.0" {
		t.Fatal("missing coordinate")
	}
}
