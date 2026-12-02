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

// Exercise the actual tree transaction and external security watermark even
// on Linux/Windows CI. Native macOS additionally runs the full self-test
// through the platform-specific package validation above.
func TestComponentSelfTestMacOSCanonicalState(t *testing.T) {
	root := t.TempDir()
	u, err := newTransactionalUpdater0156(root)
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(u.controlDir, "selftest-macos")
	m, path, desktop, err := createComponentSelfTestFixture02312(root, bundle, DeliveryTarget{Platform: "macos", Architecture: "arm64"}, "1.3.0")
	if err != nil {
		t.Fatal(err)
	}
	if m.BundleName != "Launcher.app" || m.Layout != "macos-app-bundle" || desktop != filepath.Join(root, "Launcher.app", "Contents", "MacOS", "launcher-desktop") {
		t.Fatalf("wrong layout: %+v, %s", m, desktop)
	}
	if err := validateComponentProtocols02310(m); err != nil {
		t.Fatal(err)
	}
	key, err := signComponentSelfTestFixture02312(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkComponentTrustSet02312(root, path, m, key); err != nil {
		t.Fatal(err)
	}
	if err := checkComponentGeneration02311(root, m); err != nil {
		t.Fatal(err)
	}
	// A modified helper must be rejected before the app is replaced.
	helper := filepath.Join(bundle, m.BundleName, filepath.FromSlash(m.SupportFiles[0].SourcePath))
	original, err := os.ReadFile(helper)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(helper, []byte("tampered"), 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := applyMacOSComponentUpdate0157(m, path, root, m.BundleName, true); err == nil {
		t.Fatal("tampered updater accepted")
	}
	if raw, err := os.ReadFile(desktop); err != nil || string(raw) != "old-desktop" {
		t.Fatalf("live bytes changed on failure: %q, %v", raw, err)
	}
	if err := os.WriteFile(helper, original, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := applyMacOSComponentUpdate0157(m, path, root, m.BundleName, true); err != nil {
		t.Fatal(err)
	}
	if err := commitComponentGeneration02311(root, m); err != nil {
		t.Fatal(err)
	}
	state, present, err := readComponentUpdateStateOptional01510(filepath.Join(root, filepath.FromSlash(componentUpdateStateFile0157)))
	if err != nil || !present || state.BundleName != m.BundleName || state.ManifestDigest != componentDigest02311(m) || state.SecurityGeneration != 1 {
		t.Fatalf("wrong external state: %+v, %v", state, err)
	}
	if err := reconcileInstalledComponentGeneration02311(root); err != nil {
		t.Fatal(err)
	}
	downgraded := m
	downgraded.SecurityGeneration = 0
	if err := checkComponentGeneration02311(root, downgraded); err == nil {
		t.Fatal("accepted generation downgrade")
	}
	if raw, err := os.ReadFile(desktop); err != nil || string(raw) != "new-desktop" {
		t.Fatalf("updated desktop: %q, %v", raw, err)
	}
	state.BundleName = ""
	if err := validateComponentUpdateState01510(state); err == nil {
		t.Fatal("accepted missing bundle identity")
	}
}
