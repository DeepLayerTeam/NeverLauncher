package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func componentTrustRequired02312(v string) bool {
	a, b, c, ok := parseCoreVersion(v)
	return ok && (a > 0 || b > 23 || (b == 23 && c >= 12))
}
func loadComponentPolicy02312(manifestPath string) (TrustPolicy, string, componentSignature02312, error) {
	return loadComponentPolicyWithRoot02312(manifestPath, componentSetRootKey02312)
}

func loadComponentPolicyWithRoot02312(manifestPath, trustedRoot string) (TrustPolicy, string, componentSignature02312, error) {
	var env componentSignature02312
	path := filepath.Join(filepath.Dir(manifestPath), componentPolicyFile02312)
	raw, e := os.ReadFile(path)
	if e != nil {
		return TrustPolicy{}, "", env, e
	}
	// В отличие от подписанта v1 корневой ключ делегирования v2 ОБЯЗАТЕЛЬНО должен выдаваться независимо.
	p, digest, e := VerifyTrustPolicy(raw, trustedRoot, time.Now().UTC())
	if e != nil {
		return p, "", env, e
	}
	sigRaw, e := os.ReadFile(filepath.Join(filepath.Dir(manifestPath), componentSignatureFile02312))
	if e != nil {
		return p, "", env, e
	}
	if len(sigRaw) > 4096 || decodeStrict(sigRaw, &env) != nil {
		return p, "", env, errors.New("Некорректное значение: подпись компонента версии 2")
	}
	if env.SchemaVersion != "2.0" || env.Algorithm != "ed25519" || env.TrustEpoch != p.Epoch || env.PolicySHA256 != digest {
		return p, "", env, errors.New("Несовпадение: период действия или политика доверия компонента")
	}
	return p, digest, env, nil
}
func verifyComponentTrust02312(manifestPath string) error {
	return verifyComponentTrustWithRoot02312(manifestPath, componentSetRootKey02312)
}

func verifyComponentTrustWithRoot02312(manifestPath, trustedRoot string) error {
	policy, _, env, e := loadComponentPolicyWithRoot02312(manifestPath, trustedRoot)
	if e != nil {
		return e
	}
	raw, e := os.ReadFile(manifestPath)
	if e != nil {
		return e
	}
	h := sha256.Sum256(raw)
	if !strings.EqualFold(env.ManifestSHA256, hex.EncodeToString(h[:])) {
		return errors.New("Несовпадение: контрольная сумма компонента версии 2")
	}
	signedAt, e := strictTime02312(env.SignedAt)
	if e != nil {
		return e
	}
	// Требуйте действующий статус выпуска, а не только историческую действительность:
	// отозванный или выведенный из эксплуатации подписант не может разрешить НОВОЕ обновление.
	var pub []byte
	for _, k := range policy.Keys {
		if k.ID == env.KeyID && k.Role == "component" {
			if e = policy.Authorize("component", env.KeyID, k.PublicKey, signedAt, time.Now().UTC(), true); e != nil {
				return e
			}
			pub, _ = hex.DecodeString(k.PublicKey)
			break
		}
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("Подписанту компонента %s не делегировано право подписи", env.KeyID)
	}
	sig, e := hex.DecodeString(env.Signature)
	if e != nil || len(sig) != 64 || !ed25519.Verify(ed25519.PublicKey(pub), componentTrustSignaturePayload02312(raw, env), sig) {
		return errors.New("Некорректное значение: делегированная подпись Ed25519 компонента")
	}
	return nil
}
func acceptComponentTrust02312(root, manifestPath string) error {
	return acceptComponentTrustWithRoot02312(root, manifestPath, componentSetRootKey02312)
}

func acceptComponentTrustWithRoot02312(root, manifestPath, trustedRoot string) error {
	if e := verifyComponentTrustWithRoot02312(manifestPath, trustedRoot); e != nil {
		return e
	}
	raw, e := os.ReadFile(filepath.Join(filepath.Dir(manifestPath), componentPolicyFile02312))
	if e != nil {
		return e
	}
	_, e = AcceptTrustPolicy(filepath.Join(root, ".launcher", "component-trust"), trustedRoot, raw, time.Now().UTC())
	return e
}

// Поддерживайте отдельно подписанные метаданные v2, сохраняя боковой файл v1 для
// обновления установки 0.23.11 через её существующий внешний обновлятор.
func checkComponentTrustSet02312(root, manifestPath string, m componentUpdateManifest0157, trustedRoot string) error {
	if !componentTrustRequired02312(m.ProductVersion) {
		return nil
	}
	return acceptComponentTrustWithRoot02312(root, manifestPath, trustedRoot)
}

func componentTrustSignaturePayload02312(raw []byte, env componentSignature02312) []byte {
	prefix := "Launcher-Component-v2\n" + env.KeyID + "\n" + strconv.FormatUint(env.TrustEpoch, 10) + "\n" + env.PolicySHA256 + "\n" + env.ManifestSHA256 + "\n" + env.SignedAt + "\n"
	return append([]byte(prefix), raw...)
}
