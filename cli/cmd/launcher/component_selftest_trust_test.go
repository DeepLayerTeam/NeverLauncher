package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestComponentSelfTestDelegatedTrust(t *testing.T) {
	prior := version
	t.Cleanup(func() { version = prior })
	compiledRoot := componentSetRootKey02312
	release, err := os.ReadFile(filepath.Join("..", "..", "..", "VERSION"))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"dev", strings.TrimSpace(string(release))} {
		t.Run(v, func(t *testing.T) {
			version = v
			report, err := runComponentUpdaterSelfTest0157()
			if err != nil {
				t.Fatal(err)
			}
			if report["delegatedTrust"] != "ok" || report["status"] != "ok" {
				t.Fatalf("incomplete self-test: %+v", report)
			}
			if componentSetRootKey02312 != compiledRoot {
				t.Fatal("self-test changed the compiled trust root")
			}
		})
	}
}

func TestComponentSelfTestFixtureCannotReplaceProductionRoot(t *testing.T) {
	path := filepath.Join(t.TempDir(), componentUpdateManifestFile0157)
	raw := []byte(`{"productVersion":"1.3.0","securityGeneration":1}`)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	root, err := signComponentSelfTestFixture02312(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyComponentTrustWithRoot02312(path, root); err != nil {
		t.Fatal(err)
	}
	if err := verifyComponentTrustWithRoot02312(path, strings.Repeat("12", 32)); err == nil {
		t.Fatal("fixture accepted by unrelated production root")
	}
	if err := os.WriteFile(path, append(raw, ' '), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyComponentTrustWithRoot02312(path, root); err == nil {
		t.Fatal("modified manifest accepted")
	}
}

func TestComponentSelfTestRootOverrideRejectsProductionMode(t *testing.T) {
	root := t.TempDir()
	if _, err := applyComponentPackageWithTrustRoot0157(root, "", "", root, "", 0, false, false, strings.Repeat("34", 32)); err == nil || !strings.Contains(err.Error(), "Временный корень доверия") {
		t.Fatalf("expected the production-mode override to be rejected, got %v", err)
	}
}
