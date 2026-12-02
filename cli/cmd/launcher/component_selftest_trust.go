package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// signComponentSelfTestFixture02312 signs only a caller-created temporary
// fixture. Neither root nor delegated private key is exported or persisted.
func signComponentSelfTestFixture02312(manifestPath string) (string, error) {
	rootPub, rootPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	signerPub, signerPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC().Truncate(time.Second)
	rootHex := hex.EncodeToString(rootPub)
	policy := TrustPolicy{SchemaVersion: "1.0", Domain: trustPolicyDomain02312, Epoch: 1,
		IssuedAt: now.Add(-time.Minute).Format(time.RFC3339), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339),
		Keys: []TrustKey{{ID: "component-self-test", Role: "component", PublicKey: hex.EncodeToString(signerPub), Status: "active", NotBefore: now.Add(-time.Minute).Format(time.RFC3339)}}}
	payload, err := json.Marshal(policy)
	if err != nil {
		return "", err
	}
	signedPolicy, err := SignedTrustPolicy(payload, rootPrivate)
	if err != nil {
		return "", err
	}
	_, digest, err := VerifyTrustPolicy(signedPolicy, rootHex, now)
	if err != nil {
		return "", err
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(raw)
	envelope := componentSignature02312{SchemaVersion: "2.0", Algorithm: "ed25519", KeyID: policy.Keys[0].ID,
		TrustEpoch: policy.Epoch, PolicySHA256: digest, ManifestSHA256: hex.EncodeToString(hash[:]), SignedAt: now.Format(time.RFC3339)}
	envelope.Signature = hex.EncodeToString(ed25519.Sign(signerPrivate, componentTrustSignaturePayload02312(raw, envelope)))
	signature, err := json.Marshal(envelope)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(manifestPath), componentPolicyFile02312), signedPolicy, 0600); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(manifestPath), componentSignatureFile02312), signature, 0600); err != nil {
		return "", err
	}
	return rootHex, nil
}

// createComponentSelfTestFixture02312 models the actual platform layout while
// using synthetic bytes only in the isolated self-test. On macOS component
// paths are relative to the .app, not the installation parent.
func createComponentSelfTestFixture02312(live, bundle string, target DeliveryTarget, fixtureVersion string) (componentUpdateManifest0157, string, string, error) {
	m := componentUpdateManifest0157{SchemaVersion: "1.0", Product: "Launcher", ProductVersion: fixtureVersion, Platform: target.Platform, Architecture: target.Architecture, Layout: "adjacent-files", TrustMode: "development-self-test", SecurityGeneration: 1, ComponentSet: builtInComponentProtocolSet02310(target.Platform)}
	liveBase, bundleBase, manifestDir := live, bundle, bundle
	rows := []struct{ component, path string }{{"desktop", "launcher-desktop"}, {"guard", "guard"}, {"runtime", "runtime"}, {"updater", "launcher-cli"}}
	if target.Platform == "macos" {
		m.Layout, m.BundleName = "macos-app-bundle", "Launcher.app"
		liveBase, bundleBase = filepath.Join(live, m.BundleName), filepath.Join(bundle, m.BundleName)
		manifestDir = filepath.Join(bundleBase, "Contents", "Resources")
		rows = []struct{ component, path string }{{"desktop", "Contents/MacOS/launcher-desktop"}, {"guard", "Contents/Helpers/guard"}, {"runtime", "Contents/Helpers/runtime"}, {"updater", "Contents/Helpers/launcher-cli"}}
	} else if target.Platform == "windows" {
		rows = append(rows, struct{ component, path string }{"sensor", "guard-sensor.dll"})
	}
	if err := os.MkdirAll(manifestDir, 0755); err != nil {
		return m, "", "", err
	}
	var currentDesktop string
	for _, row := range rows {
		for _, base := range []string{liveBase, bundleBase} {
			path := filepath.Join(base, filepath.FromSlash(row.path))
			if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
				return m, "", "", err
			}
			prefix := "old-"
			if base == bundleBase {
				prefix = "new-"
			}
			if err := os.WriteFile(path, []byte(prefix+row.component), 0755); err != nil {
				return m, "", "", err
			}
		}
		if row.component == "desktop" {
			currentDesktop = filepath.Join(liveBase, filepath.FromSlash(row.path))
		}
		sum, size, err := hashFile(filepath.Join(bundleBase, filepath.FromSlash(row.path)))
		if err != nil {
			return m, "", "", err
		}
		a := componentUpdateArtifact0157{Component: row.component, SourcePath: row.path, TargetPath: row.path, SHA256: sum, Size: size, Executable: true}
		if row.component == "updater" {
			m.SupportFiles = append(m.SupportFiles, a)
		} else {
			m.Components = append(m.Components, a)
		}
	}
	path := filepath.Join(manifestDir, componentUpdateManifestFile0157)
	if err := writeJSONFile(path, m); err != nil {
		return m, "", "", err
	}
	return m, path, currentDesktop, nil
}
