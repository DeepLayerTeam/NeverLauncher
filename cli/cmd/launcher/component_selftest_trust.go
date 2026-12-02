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
