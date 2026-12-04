package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"hash/crc32"
	"os"
	"path/filepath"
	"testing"
)

func fabricTestZip(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for name, raw := range entries {
		f, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.Write(raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
func testFabricNestedJar(t *testing.T) []byte {
	return fabricTestZip(t, map[string][]byte{"fabric.mod.json": []byte(`{"schemaVersion":1,"id":"mixinextras","version":"0.5.5"}`)})
}
func testFabricLoaderJar(t *testing.T, version string, nested []byte) []byte {
	metadata, err := json.Marshal(map[string]any{"schemaVersion": 1, "id": "fabricloader", "version": version, "jars": []map[string]string{{"file": "META-INF/jars/mixinextras-fabric.jar"}}})
	if err != nil {
		t.Fatal(err)
	}
	return fabricTestZip(t, map[string][]byte{"fabric.mod.json": metadata, "META-INF/jars/mixinextras-fabric.jar": nested})
}
func fabricCacheFixture(t *testing.T) (string, []vanillaDownloadedFile, string, []byte) {
	t.Helper()
	root := t.TempDir()
	nested := testFabricNestedJar(t)
	raw := testFabricLoaderJar(t, "0.20.1", nested)
	rel := "libraries/net/fabricmc/fabric-loader/0.20.1/fabric-loader-0.20.1.jar"
	dest := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dest, raw, 0644); err != nil {
		t.Fatal(err)
	}
	name := fabricProcessedName("mixinextras", "0.5.5", crc32.ChecksumIEEE(nested), uint64(len(nested)))
	return root, []vanillaDownloadedFile{{Path: rel, Size: int64(len(raw)), SHA256: sha256HexBytes(raw)}}, fabricProcessedDir + "/" + name, nested
}
func TestFabricProcessedModsMaterializeAndPackage(t *testing.T) {
	root, files, path, nested := fabricCacheFixture(t)
	for i := 0; i < 2; i++ {
		if err := materializeFabricProcessedMods(root, "0.20.1", files); err != nil {
			t.Fatal(err)
		}
	}
	actual, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(path)))
	if err != nil || !bytes.Equal(actual, nested) {
		t.Fatalf("unexpected materialized JAR: %v", err)
	}
	pkg, err := buildClientPackage(root, "e2e-project", "fabric", "dev", "1.3.0", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range pkg["manifest"].(ClientPackageManifest).Files {
		if file.Path == path {
			if !file.Required || file.SHA256 != sha256HexBytes(nested) || file.Size != int64(len(nested)) {
				t.Fatalf("incorrect manifest entry: %+v", file)
			}
			return
		}
	}
	t.Fatal("verified Fabric JAR not included in package")
}
func TestFabricProcessedModsRejectUntrustedCache(t *testing.T) {
	for _, scenario := range []string{"parent hash", "same-size tampering", "unlisted cache", "symlink"} {
		t.Run(scenario, func(t *testing.T) {
			root, files, path, nested := fabricCacheFixture(t)
			if scenario == "parent hash" {
				files[0].SHA256 = sha256HexBytes([]byte("wrong"))
			} else {
				if err := materializeFabricProcessedMods(root, "0.20.1", files); err != nil {
					t.Fatal(err)
				}
				dest := filepath.Join(root, filepath.FromSlash(path))
				switch scenario {
				case "same-size tampering":
					nested[0] ^= 1
					if err := os.WriteFile(dest, nested, 0644); err != nil {
						t.Fatal(err)
					}
				case "unlisted cache":
					if err := os.WriteFile(filepath.Join(filepath.Dir(dest), "unknown.jar"), nested, 0644); err != nil {
						t.Fatal(err)
					}
				case "symlink":
					if err := os.Remove(dest); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(filepath.Join(root, filepath.FromSlash(files[0].Path)), dest); err != nil {
						t.Skip(err)
					}
				}
			}
			if err := materializeFabricProcessedMods(root, "0.20.1", files); err == nil {
				t.Fatal("accepted untrusted input")
			}
		})
	}
}
func TestFabricProcessedNameMatchesUpstream(t *testing.T) {
	// Independent reference: Java's unsigned shift and wrapping multiply on
	// (CRC32 << 32) | uncompressedSize.
	if got := fabricProcessedName("mixinextras", "0.5.5", 0x12345678, 4096); got != "mixinextras-0.5.5-1d618ca13eab2d48.jar" {
		t.Fatalf("unexpected name: %s", got)
	}
}
