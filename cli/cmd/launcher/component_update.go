package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

const componentUpdateManifestFile0157 = "COMPONENT_UPDATE_MANIFEST.json"
const componentUpdateStateFile0157 = ".launcher/component-update-state.json"
const componentTreeSchema0157 = "1.0"

type componentUpdateArtifact0157 struct {
	Component                 string `json:"component"`
	SourcePath                string `json:"sourcePath"`
	TargetPath                string `json:"targetPath"`
	SHA256                    string `json:"sha256"`
	Size                      int64  `json:"size"`
	Executable                bool   `json:"executable,omitempty"`
	SignerThumbprint          string `json:"signerThumbprint,omitempty"`
	TimestampSignerThumbprint string `json:"timestampSignerThumbprint,omitempty"`
}

type componentUpdateManifest0157 struct {
	SchemaVersion      string                        `json:"schemaVersion"`
	Product            string                        `json:"product"`
	ProductVersion     string                        `json:"productVersion"`
	Platform           string                        `json:"platform"`
	Architecture       string                        `json:"architecture"`
	Layout             string                        `json:"layout"`
	TrustMode          string                        `json:"trustMode"`
	BundleName         string                        `json:"bundleName,omitempty"`
	Components         []componentUpdateArtifact0157 `json:"components"`
	SupportFiles       []componentUpdateArtifact0157 `json:"supportFiles,omitempty"`
	ComponentSet       *componentSet02310            `json:"componentSet,omitempty"`
	SecurityGeneration uint64                        `json:"securityGeneration,omitempty"`
}

type componentUpdateState0157 struct {
	SchemaVersion      string                        `json:"schemaVersion"`
	ToolVersion        string                        `json:"toolVersion"`
	Version            string                        `json:"version"`
	Platform           string                        `json:"platform"`
	Architecture       string                        `json:"architecture"`
	UpdatedAt          string                        `json:"updatedAt"`
	Components         []componentUpdateArtifact0157 `json:"components"`
	SupportFiles       []componentUpdateArtifact0157 `json:"supportFiles,omitempty"`
	SecurityGeneration uint64                        `json:"securityGeneration,omitempty"`
	BundleName         string                        `json:"bundleName,omitempty"`
	ManifestDigest     string                        `json:"manifestDigest,omitempty"`
}

type componentTreeJournal0157 struct {
	SchemaVersion string `json:"schemaVersion"`
	EngineVersion string `json:"engineVersion"`
	ID            string `json:"id"`
	Root          string `json:"root"`
	LiveRel       string `json:"liveRel"`
	StagePath     string `json:"stagePath"`
	BackupPath    string `json:"backupPath"`
	FailedPath    string `json:"failedPath"`
	FromVersion   string `json:"fromVersion,omitempty"`
	ToVersion     string `json:"toVersion"`
	Phase         string `json:"phase"`
	CreatedAt     string `json:"createdAt"`
	UpdatedAt     string `json:"updatedAt"`
	Error         string `json:"error,omitempty"`
}

func componentTransactionalUpdateRequired0157(ver string) bool {
	major, minor, patch, ok := parseCoreVersion(ver)
	if !ok {
		return false
	}
	return major > 0 || (major == 0 && (minor > 15 || (minor == 15 && patch >= 7)))
}

func componentUpdateCurrentTarget0157() (DeliveryTarget, error) {
	return currentDeliveryTarget()
}

func validSHA256Hex0157(value string) bool {
	decoded, err := hex.DecodeString(strings.TrimSpace(value))
	return err == nil && len(decoded) == sha256.Size
}

func validateComponentRelativePath0157(value string) error {
	if err := validateUpdaterPath0156(value); err != nil {
		return err
	}
	if strings.HasPrefix(strings.ToLower(value), ".launcher/updater/") {
		return fmt.Errorf("Путь компонента конфликтует со служебным каталогом обновления: %s", value)
	}
	return nil
}

func readComponentUpdateManifest0157(path string) (componentUpdateManifest0157, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return componentUpdateManifest0157{}, err
	}
	if len(raw) == 0 || len(raw) > 512*1024 {
		return componentUpdateManifest0157{}, errors.New("Недопустимый размер манифеста обновления компонентов")
	}
	var manifest componentUpdateManifest0157
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return componentUpdateManifest0157{}, fmt.Errorf("Некорректное значение: %s: %w", componentUpdateManifestFile0157, err)
	}
	return manifest, nil
}

func validateComponentUpdateManifest0157(manifest componentUpdateManifest0157, manifestDir string, allowDevelopment bool) error {
	if (manifest.SchemaVersion != "1.0" && manifest.SchemaVersion != "2.0") || manifest.Product != "Launcher" || strings.TrimSpace(manifest.ProductVersion) == "" {
		return errors.New("Несовпадение идентификатора или схемы манифеста обновления компонентов")
	}
	if componentCoordinationRequired02310(manifest.ProductVersion) {
		if err := validateComponentProtocols02310(manifest); err != nil {
			return err
		}
	}
	if componentSecurityRequired02311(manifest.ProductVersion) && manifest.SecurityGeneration == 0 {
		return errors.New("Для версии 0.23.11 и новее подписанное поле securityGeneration компонента должно быть положительным")
	}
	target, err := componentUpdateCurrentTarget0157()
	if err != nil {
		return err
	}
	platform, err := normalizeDeliveryPlatform(manifest.Platform)
	if err != nil {
		return err
	}
	arch, err := normalizeDeliveryArchitecture(manifest.Architecture)
	if err != nil {
		return err
	}
	if platform != target.Platform || arch != target.Architecture {
		return fmt.Errorf("Несовпадение целевой платформы пакета компонентов: пакет=%s/%s, хост=%s/%s", platform, arch, target.Platform, target.Architecture)
	}
	if manifest.Platform != platform || manifest.Architecture != arch {
		return errors.New("Цель пакета компонентов должна использовать канонические обозначения платформы и архитектуры")
	}
	if manifest.Layout != "adjacent-files" && manifest.Layout != "macos-app-bundle" {
		return fmt.Errorf("Неподдерживаемая структура обновления компонентов %q", manifest.Layout)
	}
	if manifest.Layout == "macos-app-bundle" && platform != "macos" {
		return errors.New("Структура macos-app-bundle допустима только на macOS")
	}
	expected := map[string]bool{"desktop": false, "guard": false, "runtime": false}
	if platform == "windows" && guardSensorRequired0182(manifest.ProductVersion) {
		expected["sensor"] = false
	}
	if len(manifest.Components) != len(expected) {
		return fmt.Errorf("Манифест обновления содержит %d обязательных компонентов вместо ожидаемых %d", len(manifest.Components), len(expected))
	}
	seenTargets := map[string]bool{}
	sourceBase := manifestDir
	if manifest.Layout == "macos-app-bundle" && filepath.Base(manifestDir) == "Resources" {
		contents := filepath.Dir(manifestDir)
		sourceBase = filepath.Dir(contents)
	}
	for _, item := range append(append([]componentUpdateArtifact0157{}, manifest.Components...), manifest.SupportFiles...) {
		if err := validateComponentRelativePath0157(item.SourcePath); err != nil {
			return fmt.Errorf("Небезопасный исходный путь компонента %q: %w", item.SourcePath, err)
		}
		if err := validateComponentRelativePath0157(item.TargetPath); err != nil {
			return fmt.Errorf("Небезопасный целевой путь компонента %q: %w", item.TargetPath, err)
		}
		if item.Size <= 0 || !validSHA256Hex0157(item.SHA256) {
			return fmt.Errorf("Недопустимые метаданные компонента %s", item.Component)
		}
		key := strings.ToLower(item.TargetPath)
		if runtime.GOOS != "windows" {
			key = item.TargetPath
		}
		if seenTargets[key] {
			return fmt.Errorf("Повторяющийся целевой путь компонента %s", item.TargetPath)
		}
		seenTargets[key] = true
		source := filepath.Join(sourceBase, filepath.FromSlash(item.SourcePath))
		if err := verifyUpdaterFile0156(source, item.Size, item.SHA256); err != nil {
			return fmt.Errorf("Проверка источника пакета компонентов %s: %w", item.SourcePath, err)
		}
	}
	for _, item := range manifest.Components {
		if _, ok := expected[item.Component]; !ok {
			return fmt.Errorf("Неизвестный обязательный компонент %q", item.Component)
		}
		if expected[item.Component] {
			return fmt.Errorf("Повторяющийся обязательный компонент %q", item.Component)
		}
		expected[item.Component] = true
		if !item.Executable {
			return fmt.Errorf("Обязательный компонент %s должен быть исполняемым", item.Component)
		}
	}
	for component, present := range expected {
		if !present {
			return fmt.Errorf("В манифесте обновления компонентов отсутствует %s", component)
		}
	}
	if allowDevelopment && (manifest.TrustMode == "development-self-test" || manifest.TrustMode == "unsigned-development" || manifest.TrustMode == "adhoc-development") {
		return nil
	}
	switch platform {
	case "windows":
		if manifest.TrustMode != "authenticode-rfc3161" {
			return errors.New("Для рабочего обновления компонентов Windows требуется trustMode authenticode-rfc3161")
		}
		for _, item := range append(append([]componentUpdateArtifact0157{}, manifest.Components...), manifest.SupportFiles...) {
			if item.Component != "updater" && !containsCoreComponent02310(item.Component) {
				continue
			}
			if !windowsCertThumbprintRE0152.MatchString(item.SignerThumbprint) || !windowsCertThumbprintRE0152.MatchString(item.TimestampSignerThumbprint) {
				return fmt.Errorf("У компонента Windows %s отсутствуют сведения о подписанте или метке времени", item.Component)
			}
		}
	case "linux":
		if manifest.TrustMode != "sha256-delivery" {
			return errors.New("Для рабочего обновления компонентов Linux требуется trustMode sha256-delivery")
		}
	case "macos":
		if manifest.TrustMode != "developer-id-notarized" {
			return errors.New("Для рабочего обновления компонентов macOS требуется trustMode developer-id-notarized")
		}
	}
	return nil
}

func verifyComponentBinaries0157(manifest componentUpdateManifest0157, base string, installed bool, allowDevelopment bool) error {
	if allowDevelopment && (manifest.TrustMode == "development-self-test" || manifest.TrustMode == "unsigned-development" || manifest.TrustMode == "adhoc-development") {
		for _, item := range manifest.Components {
			path := filepath.Join(base, filepath.FromSlash(item.TargetPath))
			if !installed {
				path = filepath.Join(base, filepath.FromSlash(item.SourcePath))
			}
			if err := verifyUpdaterFile0156(path, item.Size, item.SHA256); err != nil {
				return err
			}
		}
		return nil
	}
	for _, item := range append(append([]componentUpdateArtifact0157{}, manifest.Components...), manifest.SupportFiles...) {
		if item.Component != "updater" && !containsCoreComponent02310(item.Component) {
			continue
		}
		rel := item.TargetPath
		if !installed {
			rel = item.SourcePath
		}
		path := filepath.Join(base, filepath.FromSlash(rel))
		if err := verifyUpdaterFile0156(path, item.Size, item.SHA256); err != nil {
			return fmt.Errorf("Проверка хеша %s: %w", item.Component, err)
		}
		switch manifest.Platform {
		case "windows":
			pe, err := inspectWindowsPEFile0152(path)
			if err != nil || pe.Architecture != manifest.Architecture || !pe.HasSignature {
				return fmt.Errorf("%s: проверка границы Windows PE/AuthentiCode не пройдена: %v", item.Component, err)
			}
			if err := verifyWindowsAuthenticodeNative0152(path, item.SignerThumbprint, item.TimestampSignerThumbprint); err != nil {
				return fmt.Errorf("%s: проверка Authenticode: %w", item.Component, err)
			}
		case "linux":
			elf, err := inspectLinuxELFFile0153(path)
			if err != nil || elf.Architecture != manifest.Architecture {
				return fmt.Errorf("%s: проверка архитектуры ELF: %v", item.Component, err)
			}
		case "macos":
			macho, err := inspectMacOSMachOFile0154(path)
			if err != nil || macho.Architecture != manifest.Architecture || !macho.HasCodeSignature {
				return fmt.Errorf("%s: проверка подписи и архитектуры Mach-O: %v", item.Component, err)
			}
		}
	}
	return nil
}

func hashPackagePin0157(packagePath, expected string, allowDevelopment bool) error {
	if stat, err := os.Stat(packagePath); err != nil {
		return err
	} else if stat.IsDir() {
		if !allowDevelopment {
			return errors.New("Для рабочего обновления компонентов требуется закреплённый архив, а не распакованный каталог")
		}
		return nil
	}
	if !validSHA256Hex0157(expected) {
		if allowDevelopment && strings.TrimSpace(expected) == "" {
			return nil
		}
		return errors.New("Для обновления компонентов требуется --expected-sha256 с 64-символьным шестнадцатеричным хешем пакета")
	}
	actual, _, err := hashFile(packagePath)
	if err != nil {
		return err
	}
	if !strings.EqualFold(actual, expected) {
		return fmt.Errorf("Несовпадение SHA-256 пакета обновления компонентов: получено=%s, ожидалось=%s", actual, strings.ToLower(expected))
	}
	return nil
}

func verifyPackageAgainstDelivery0157(deliveryPath, packagePath, expectedSHA string) error {
	if strings.TrimSpace(deliveryPath) == "" {
		return nil
	}
	dir := filepath.Dir(deliveryPath)
	if filepath.Base(deliveryPath) != deliveryManifestFile0151 {
		return errors.New("Параметр --delivery-manifest должен указывать на DELIVERY_MANIFEST.json")
	}
	manifest, err := readDeliveryManifest0151(dir)
	if err != nil {
		return err
	}
	name := filepath.Base(packagePath)
	for _, artifact := range manifest.Artifacts {
		if artifact.Name == name {
			if artifact.Component != "desktop-package" || !strings.EqualFold(artifact.SHA256, expectedSHA) {
				return errors.New("Пакет обновления компонентов не привязан к хешу манифеста доставки")
			}
			return nil
		}
	}
	return fmt.Errorf("Пакет обновления компонентов %s отсутствует в DELIVERY_MANIFEST.json", name)
}

func extractComponentPackage0157(packagePath, dst string) error {
	st, err := os.Stat(packagePath)
	if err != nil {
		return err
	}
	if st.IsDir() {
		return copyComponentTree0157(packagePath, dst)
	}
	lower := strings.ToLower(packagePath)
	if strings.HasSuffix(lower, ".zip") {
		if runtime.GOOS == "darwin" {
			cmd := exec.Command("/usr/bin/ditto", "-x", "-k", packagePath, dst)
			if out, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("Ошибка распаковки через ditto: %w: %s", err, strings.TrimSpace(string(out)))
			}
			return nil
		}
		return extractComponentZip0157(packagePath, dst)
	}
	if strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz") {
		return extractComponentTarGz0157(packagePath, dst)
	}
	return fmt.Errorf("Неподдерживаемый формат пакета компонентов: %s", filepath.Base(packagePath))
}

func safeExtractPath0157(root, name string) (string, error) {
	if name == "" || strings.ContainsRune(name, '\x00') || filepath.IsAbs(name) || strings.Contains(name, "\\") {
		return "", fmt.Errorf("Небезопасный объект: элемент пакета %q", name)
	}
	clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(name)))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || clean != strings.TrimSuffix(name, "/") {
		return "", fmt.Errorf("Небезопасный объект: элемент пакета %q", name)
	}
	return filepath.Join(root, filepath.FromSlash(clean)), nil
}

func extractComponentZip0157(path, dst string) error {
	r, err := zip.OpenReader(path)
	if err != nil {
		return err
	}
	defer r.Close()
	var total int64
	for _, file := range r.File {
		name := strings.TrimSuffix(file.Name, "/")
		if name == "" {
			continue
		}
		target, err := safeExtractPath0157(dst, name)
		if err != nil {
			return err
		}
		mode := file.Mode()
		if mode&os.ModeSymlink != 0 || (!file.FileInfo().IsDir() && !mode.IsRegular()) {
			return fmt.Errorf("Элемент пакета должен быть обычным файлом или каталогом: %s", name)
		}
		if file.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		total += int64(file.UncompressedSize64)
		if total > 8<<30 {
			return errors.New("Пакет компонентов превышает лимит распаковки 8 ГиБ")
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := file.Open()
		if err != nil {
			return err
		}
		perm := mode.Perm()
		if perm == 0 {
			perm = 0o644
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
		if err != nil {
			rc.Close()
			return err
		}
		_, copyErr := io.Copy(out, io.LimitReader(rc, int64(file.UncompressedSize64)+1))
		closeErr := out.Close()
		rc.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

func extractComponentTarGz0157(path, dst string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var total int64
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		name := strings.TrimSuffix(h.Name, "/")
		if name == "" {
			continue
		}
		target, err := safeExtractPath0157(dst, name)
		if err != nil {
			return err
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			total += h.Size
			if h.Size < 0 || total > 8<<30 {
				return errors.New("Пакет компонентов превышает лимит распаковки 8 ГиБ")
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			mode := os.FileMode(h.Mode).Perm()
			if mode == 0 {
				mode = 0o644
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
			if err != nil {
				return err
			}
			_, copyErr := io.CopyN(out, tr, h.Size)
			closeErr := out.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
		default:
			return fmt.Errorf("Тип элемента пакета запрещён: %s", h.Name)
		}
	}
	return nil
}

func copyComponentTree0157(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return os.MkdirAll(dst, 0o755)
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("Пакет компонентов для разработки содержит символическую ссылку: %s", rel)
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("Пакет компонентов для разработки содержит нестандартный файл: %s", rel)
		}
		return copyUpdaterSource0156(path, target, info.Mode().Perm())
	})
}

func findComponentManifest0157(root string) (string, error) {
	matches := []string{}
	count := 0
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		count++
		if count > 20000 {
			return errors.New("Пакет компонентов содержит слишком много элементов файловой системы")
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("Пакет компонентов содержит символическую ссылку: %s", path)
		}
		if !d.IsDir() && d.Name() == componentUpdateManifestFile0157 {
			matches = append(matches, path)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if len(matches) != 1 {
		return "", fmt.Errorf("Пакет компонента должен содержать ровно один %s, найдено %d", componentUpdateManifestFile0157, len(matches))
	}
	return matches[0], nil
}

func componentUpdateInstallRoot0157(currentDesktop, explicitRoot string, manifest componentUpdateManifest0157) (root, liveBundle string, err error) {
	currentDesktop = strings.TrimSpace(currentDesktop)
	if manifest.Layout == "macos-app-bundle" {
		if currentDesktop == "" {
			return "", "", errors.New("Для обновления компонента macOS требуется --current-desktop")
		}
		abs, err := filepath.Abs(currentDesktop)
		if err != nil {
			return "", "", err
		}
		macosDir := filepath.Dir(abs)
		contents := filepath.Dir(macosDir)
		bundle := filepath.Dir(contents)
		if filepath.Base(macosDir) != "MacOS" || filepath.Base(contents) != "Contents" || !strings.HasSuffix(strings.ToLower(filepath.Base(bundle)), ".app") {
			return "", "", errors.New("Текущий Desktop запущен не из пакета macOS .app/Contents/MacOS")
		}
		parent := filepath.Dir(bundle)
		if explicitRoot != "" {
			explicit, e := filepath.Abs(explicitRoot)
			if e != nil || filepath.Clean(explicit) != filepath.Clean(parent) {
				return "", "", errors.New("--root не соответствует родительскому каталогу текущего приложения macOS")
			}
		}
		return parent, filepath.Base(bundle), nil
	}
	if explicitRoot != "" {
		root, err := filepath.Abs(explicitRoot)
		return root, "", err
	}
	if currentDesktop == "" {
		return "", "", errors.New("component update: требуется «--root или --current-desktop»")
	}
	abs, err := filepath.Abs(currentDesktop)
	if err != nil {
		return "", "", err
	}
	return filepath.Dir(abs), "", nil
}

func currentComponentVersion0157(root string) string {
	_, _ = migrateComponentUpdateState01510(root)
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(componentUpdateStateFile0157)))
	if err != nil {
		return ""
	}
	var state componentUpdateState0157
	if json.Unmarshal(raw, &state) == nil && validateComponentUpdateState01510(state) == nil {
		return strings.TrimSpace(state.Version)
	}
	return ""
}

func componentStateBytes0157(manifest componentUpdateManifest0157) ([]byte, error) {
	state := componentUpdateState0157{
		SchemaVersion: "1.0", ToolVersion: version, Version: manifest.ProductVersion,
		Platform: manifest.Platform, Architecture: manifest.Architecture,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano), Components: manifest.Components, SupportFiles: manifest.SupportFiles,
		SecurityGeneration: manifest.SecurityGeneration, BundleName: manifest.BundleName, ManifestDigest: componentDigest02311(manifest),
	}
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func waitForComponentParent0157(pid int, timeout time.Duration) error {
	if pid <= 0 {
		return nil
	}
	if pid == os.Getpid() {
		return errors.New("Параметр --wait-pid не должен указывать на сам процесс обновления")
	}
	deadline := time.Now().Add(timeout)
	for updaterProcessAlive0156(pid) {
		if time.Now().After(deadline) {
			return fmt.Errorf("Превышено время ожидания завершения Desktop с PID=%d", pid)
		}
		time.Sleep(100 * time.Millisecond)
	}
	// В Windows дескриптор процесса может исчезнуть непосредственно перед полным освобождением отображений исполняемого файла.
	if runtime.GOOS == "windows" {
		time.Sleep(250 * time.Millisecond)
	}
	return nil
}

func applyAdjacentComponentUpdate0157(manifest componentUpdateManifest0157, manifestDir, root, currentDesktop string, allowDevelopment bool) (map[string]any, error) {
	updater, err := newTransactionalUpdater0156(root)
	if err != nil {
		return nil, err
	}
	if _, err := migrateComponentUpdateState01510(root); err != nil {
		return nil, fmt.Errorf("Миграция состояния обновления компонентов: %w", err)
	}
	files := []updaterFileSpec0156{}
	for _, item := range append(append([]componentUpdateArtifact0157{}, manifest.Components...), manifest.SupportFiles...) {
		files = append(files, updaterFileSpec0156{
			Path: item.TargetPath, Source: filepath.Join(manifestDir, filepath.FromSlash(item.SourcePath)),
			Size: item.Size, SHA256: item.SHA256, Executable: item.Executable,
		})
	}
	stateBytes, err := componentStateBytes0157(manifest)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(stateBytes)
	files = append(files, updaterFileSpec0156{Path: componentUpdateStateFile0157, Data: stateBytes, Size: int64(len(stateBytes)), SHA256: hex.EncodeToString(sum[:])})
	remove := []string{}
	if strings.TrimSpace(currentDesktop) != "" {
		abs, err := filepath.Abs(currentDesktop)
		if err != nil {
			return nil, err
		}
		rootAbs, _ := filepath.Abs(root)
		if filepath.Clean(filepath.Dir(abs)) == filepath.Clean(rootAbs) {
			desktopTarget := ""
			for _, item := range manifest.Components {
				if item.Component == "desktop" {
					desktopTarget = item.TargetPath
				}
			}
			oldRel := filepath.ToSlash(filepath.Base(abs))
			if desktopTarget != "" && !strings.EqualFold(oldRel, desktopTarget) {
				if err := validateComponentRelativePath0157(oldRel); err != nil {
					return nil, err
				}
				remove = append(remove, oldRel)
			}
		}
	}
	verify := func() error {
		if err := verifyComponentBinaries0157(manifest, root, true, allowDevelopment); err != nil {
			return err
		}
		for _, item := range manifest.SupportFiles {
			if err := verifyUpdaterFile0156(filepath.Join(root, filepath.FromSlash(item.TargetPath)), item.Size, item.SHA256); err != nil {
				return err
			}
		}
		return nil
	}
	report, err := updater.apply(updaterRequest0156{
		Root: root, Namespace: "desktop-guard-runtime", FromVersion: currentComponentVersion0157(root), ToVersion: manifest.ProductVersion,
		Files: files, Remove: remove, Verify: verify,
	})
	if err != nil {
		return nil, err
	}
	components := make([]string, 0, len(manifest.Components))
	for _, item := range manifest.Components {
		components = append(components, item.Component)
	}
	report["components"] = components
	report["layout"] = manifest.Layout
	report["restartExecutable"] = filepath.Join(root, filepath.FromSlash(componentTargetPath0157(manifest, "desktop")))
	return report, nil
}

func componentTargetPath0157(manifest componentUpdateManifest0157, component string) string {
	for _, item := range manifest.Components {
		if item.Component == component {
			return item.TargetPath
		}
	}
	return ""
}

func componentTreeJournalDir0157(u *transactionalUpdater0156, id string) string {
	return filepath.Join(u.controlDir, "component-trees", id)
}

func componentTreeJournalPath0157(u *transactionalUpdater0156, id string) string {
	return filepath.Join(componentTreeJournalDir0157(u, id), "journal.json")
}

func writeComponentTreeJournal0157(u *transactionalUpdater0156, journal *componentTreeJournal0157) error {
	journal.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	raw, err := json.MarshalIndent(journal, "", "  ")
	if err != nil {
		return err
	}
	path := componentTreeJournalPath0157(u, journal.ID)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := writeUpdaterBytes0156(path+".tmp", append(raw, '\n'), 0o600); err != nil {
		return err
	}
	if err := replaceFileAtomicPortable(path+".tmp", path); err != nil {
		return err
	}
	syncDirBestEffort0156(filepath.Dir(path))
	return nil
}

func readComponentTreeJournal0157(u *transactionalUpdater0156, id string) (*componentTreeJournal0157, error) {
	raw, err := os.ReadFile(componentTreeJournalPath0157(u, id))
	if err != nil {
		return nil, err
	}
	var journal componentTreeJournal0157
	if err := json.Unmarshal(raw, &journal); err != nil {
		return nil, err
	}
	if journal.SchemaVersion != componentTreeSchema0157 || journal.ID != id || filepath.Clean(journal.Root) != u.root {
		return nil, fmt.Errorf("Недопустимый журнал дерева компонентов %s", id)
	}
	return &journal, nil
}

func safeComponentTreePath0157(u *transactionalUpdater0156, rel string) (string, error) {
	if rel == "" || filepath.IsAbs(rel) || strings.Contains(rel, "\\") {
		return "", fmt.Errorf("Небезопасный объект: путь в дереве компонентов %q", rel)
	}
	clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(rel)))
	if clean != rel || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(strings.ToLower(clean), ".launcher/") {
		return "", fmt.Errorf("Небезопасный объект: путь в дереве компонентов %q", rel)
	}
	return filepath.Join(u.root, filepath.FromSlash(clean)), nil
}

func rollbackComponentTreeLocked0157(u *transactionalUpdater0156, journal *componentTreeJournal0157, cause error) error {
	journal.Phase = "rolling-back"
	if cause != nil {
		journal.Error = cause.Error()
	}
	_ = writeComponentTreeJournal0157(u, journal)
	live, err := safeComponentTreePath0157(u, journal.LiveRel)
	if err != nil {
		return err
	}
	if st, err := os.Lstat(live); err == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
			return errors.New("Откат дерева компонентов отклонён: текущий пакет не является каталогом")
		}
		_ = os.RemoveAll(journal.FailedPath)
		if err := os.Rename(live, journal.FailedPath); err != nil {
			return fmt.Errorf("Не удалось сохранить неисправный пакет компонентов: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if st, err := os.Lstat(journal.BackupPath); err == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
			return errors.New("Резервная копия дерева компонентов не является безопасным каталогом")
		}
		if err := os.Rename(journal.BackupPath, live); err != nil {
			return fmt.Errorf("Восстановление резервной копии пакета компонентов: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	syncDirBestEffort0156(u.root)
	journal.Phase = "rolled-back"
	if err := writeComponentTreeJournal0157(u, journal); err != nil {
		return err
	}
	if err := removeSafeComponentTreePayload01510(u, journal); err != nil {
		return fmt.Errorf("Очистка содержимого дерева компонентов после отката: %w", err)
	}
	return nil
}

func (u *transactionalUpdater0156) recoverComponentTreesLocked0157() ([]string, error) {
	root := filepath.Join(u.controlDir, "component-trees")
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return []string{}, nil
	}
	if err != nil {
		return nil, err
	}
	ids := []string{}
	for _, entry := range entries {
		if entry.IsDir() {
			ids = append(ids, entry.Name())
		}
	}
	sort.Strings(ids)
	recovered := []string{}
	for _, id := range ids {
		journal, err := readComponentTreeJournal0157(u, id)
		if err != nil {
			return recovered, err
		}
		switch journal.Phase {
		case "committed", "rolled-back":
			continue
		case "prepared":
			journal.Phase = "rolled-back"
			journal.Error = "Восстановлена подготовленная транзакция дерева компонентов до переключения работающей версии"
			if err := writeComponentTreeJournal0157(u, journal); err != nil {
				return recovered, err
			}
			if err := removeSafeComponentTreePayload01510(u, journal); err != nil {
				return recovered, err
			}
		case "old-moved", "new-moved", "verifying", "rolling-back":
			if err := rollbackComponentTreeLocked0157(u, journal, errors.New("Восстановление после сбоя")); err != nil {
				return recovered, err
			}
		default:
			return recovered, fmt.Errorf("Неизвестная фаза транзакции дерева компонентов %q", journal.Phase)
		}
		recovered = append(recovered, id)
	}
	return recovered, nil
}

func applyComponentTree0157(u *transactionalUpdater0156, liveRel, stagePath, fromVersion, toVersion string, verify func(string) error) (map[string]any, error) {
	if err := u.acquireLock(false); err != nil {
		return nil, err
	}
	defer u.releaseLock()
	fileRecovered, err := u.recoverIncompleteLocked()
	if err != nil {
		return nil, err
	}
	treeRecovered, err := u.recoverComponentTreesLocked0157()
	if err != nil {
		return nil, err
	}
	live, err := safeComponentTreePath0157(u, liveRel)
	if err != nil {
		return nil, err
	}
	stageAbs, err := filepath.Abs(stagePath)
	if err != nil {
		return nil, err
	}
	controlAbs, _ := filepath.Abs(u.controlDir)
	relControl, err := filepath.Rel(controlAbs, stageAbs)
	if err != nil || relControl == "." || relControl == ".." || strings.HasPrefix(relControl, ".."+string(filepath.Separator)) {
		return nil, errors.New("Подготовка дерева компонентов должна происходить внутри служебного каталога обновления в рабочей файловой системе")
	}
	for label, path := range map[string]string{"live": live, "stage": stageAbs} {
		st, err := os.Lstat(path)
		if err != nil {
			return nil, fmt.Errorf("Дерево компонентов %s: %w", label, err)
		}
		if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
			return nil, fmt.Errorf("Дерево компонентов %s должно быть каталогом, а не символической ссылкой", label)
		}
	}
	id, err := newUpdaterTransactionID0156()
	if err != nil {
		return nil, err
	}
	txDir := componentTreeJournalDir0157(u, id)
	if err := os.MkdirAll(txDir, 0o700); err != nil {
		return nil, err
	}
	journal := &componentTreeJournal0157{
		SchemaVersion: componentTreeSchema0157, EngineVersion: version, ID: id, Root: u.root,
		LiveRel: liveRel, StagePath: stageAbs, BackupPath: filepath.Join(txDir, "backup"), FailedPath: filepath.Join(txDir, "failed"),
		FromVersion: fromVersion, ToVersion: toVersion, Phase: "prepared", CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	if err := writeComponentTreeJournal0157(u, journal); err != nil {
		return nil, err
	}
	if err := os.Rename(live, journal.BackupPath); err != nil {
		return nil, fmt.Errorf("Перенос рабочего пакета компонентов в резервную копию: %w", err)
	}
	syncDirBestEffort0156(u.root)
	journal.Phase = "old-moved"
	if err := writeComponentTreeJournal0157(u, journal); err != nil {
		_ = os.Rename(journal.BackupPath, live)
		return nil, err
	}
	if err := os.Rename(stageAbs, live); err != nil {
		rb := rollbackComponentTreeLocked0157(u, journal, err)
		if rb != nil {
			return nil, fmt.Errorf("Переключение дерева компонентов не удалось: %v; откат также не удался: %w", err, rb)
		}
		return nil, err
	}
	syncDirBestEffort0156(u.root)
	journal.Phase = "new-moved"
	if err := writeComponentTreeJournal0157(u, journal); err != nil {
		rb := rollbackComponentTreeLocked0157(u, journal, err)
		if rb != nil {
			return nil, fmt.Errorf("Ошибка журнала дерева компонентов после переключения: %v; откат также не удался: %w", err, rb)
		}
		return nil, err
	}
	journal.Phase = "verifying"
	if err := writeComponentTreeJournal0157(u, journal); err != nil {
		rb := rollbackComponentTreeLocked0157(u, journal, err)
		if rb != nil {
			return nil, fmt.Errorf("Ошибка журнала проверки дерева компонентов: %v; откат также не удался: %w", err, rb)
		}
		return nil, err
	}
	if verify != nil {
		if err := verify(live); err != nil {
			rb := rollbackComponentTreeLocked0157(u, journal, err)
			if rb != nil {
				return nil, fmt.Errorf("Проверка дерева компонентов не удалась: %v; откат также не удался: %w", err, rb)
			}
			return nil, fmt.Errorf("Транзакция дерева компонентов %s откатилась: %w", id, err)
		}
	}
	journal.Phase = "committed"
	journal.Error = ""
	if err := writeComponentTreeJournal0157(u, journal); err != nil {
		rb := rollbackComponentTreeLocked0157(u, journal, err)
		if rb != nil {
			return nil, fmt.Errorf("Ошибка записи журнала фиксации дерева компонентов: %v; откат также не удался: %w", err, rb)
		}
		return nil, err
	}
	if err := removeSafeComponentTreePayload01510(u, journal); err != nil {
		return nil, fmt.Errorf("Очистка содержимого зафиксированного дерева компонентов: %w", err)
	}
	return map[string]any{
		"schemaVersion": componentTreeSchema0157, "toolVersion": version, "engine": "unified-transactional-updater",
		"transactionId": id, "namespace": "desktop-guard-runtime-app-bundle", "fromVersion": fromVersion, "toVersion": toVersion,
		"root": u.root, "layout": "macos-app-bundle", "recovered": append(fileRecovered, treeRecovered...), "status": "committed",
	}, nil
}

func verifyMacOSInstalledBundle0157(manifest componentUpdateManifest0157, appRoot string, allowDevelopment bool) error {
	if err := verifyComponentBinaries0157(manifest, appRoot, true, allowDevelopment); err != nil {
		return err
	}
	if allowDevelopment && manifest.TrustMode == "development-self-test" {
		return nil
	}
	for _, command := range [][]string{{"/usr/bin/codesign", "--verify", "--deep", "--strict", "--verbose=2", appRoot}, {"/usr/bin/xcrun", "stapler", "validate", appRoot}, {"/usr/sbin/spctl", "--assess", "--type", "execute", "--verbose=2", appRoot}} {
		cmd := exec.Command(command[0], command[1:]...)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("Проверка macOS после обновления не пройдена: %s: %w: %s", strings.Join(command, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func applyMacOSComponentUpdate0157(manifest componentUpdateManifest0157, manifestPath, root, liveBundle string, allowDevelopment bool) (map[string]any, error) {
	manifestDir := filepath.Dir(manifestPath)
	appSource := manifestDir
	for filepath.Base(appSource) != liveBundle {
		parent := filepath.Dir(appSource)
		if parent == appSource {
			return nil, fmt.Errorf("Манифест компонента находится вне ожидаемого пакета приложения %s", liveBundle)
		}
		appSource = parent
	}
	if filepath.Base(appSource) != liveBundle {
		return nil, errors.New("Несовпадение идентификатора пакета приложения в пакете компонентов")
	}
	updater, err := newTransactionalUpdater0156(root)
	if err != nil {
		return nil, err
	}
	if err := verifyComponentBinaries0157(manifest, appSource, true, allowDevelopment); err != nil {
		return nil, fmt.Errorf("Проверка подготовленного компонента macOS: %w", err)
	}
	if _, err := migrateComponentUpdateState01510(root); err != nil {
		return nil, fmt.Errorf("Миграция состояния компонентов: %w", err)
	}
	fromVersion := currentComponentVersion0157(root)
	statePath := filepath.Join(root, filepath.FromSlash(componentUpdateStateFile0157))
	if fromVersion == "" {
		// Пакеты разработки версий 0.15.7–0.15.9 могли хранить состояние внутри приложения.
		legacyEmbedded := filepath.Join(root, liveBundle, "Contents", "Resources", "COMPONENT_UPDATE_STATE.json")
		if raw, err := os.ReadFile(legacyEmbedded); err == nil {
			var state componentUpdateState0157
			if json.Unmarshal(raw, &state) == nil && validateComponentUpdateState01510(state) == nil {
				fromVersion = state.Version
			}
		}
	}
	stateBytes, err := componentStateBytes0157(manifest)
	if err != nil {
		return nil, err
	}
	stateTarget := filepath.Join(appSource, "Contents", "Resources", "COMPONENT_UPDATE_STATE.json")
	if err := os.WriteFile(stateTarget, stateBytes, 0o644); err != nil {
		return nil, err
	}
	// В самопроверках разработки используется искусственное дерево без подписи. Производственные
	// пакеты уже подписаны или нотариально заверены; изменение после распаковки нарушит подпись
	// внешнего пакета. Поэтому рабочее состояние сохраняется вне пакета приложения после фиксации.
	if !allowDevelopment || manifest.TrustMode != "development-self-test" {
		_ = os.Remove(stateTarget)
	}
	report, err := applyComponentTree0157(updater, liveBundle, appSource, fromVersion, manifest.ProductVersion, func(live string) error {
		return verifyMacOSInstalledBundle0157(manifest, live, allowDevelopment)
	})
	if err != nil {
		return nil, err
	}
	if !allowDevelopment || manifest.TrustMode != "development-self-test" {
		var state componentUpdateState0157
		if err := json.Unmarshal(stateBytes, &state); err != nil {
			return nil, err
		}
		if err := writeJSONFileAtomicMode(statePath, state, 0o600); err != nil {
			return nil, fmt.Errorf("Сохранение канонического состояния обновления компонентов: %w", err)
		}
	}
	report["components"] = []string{"desktop", "guard", "runtime"}
	report["restartExecutable"] = filepath.Join(root, liveBundle, filepath.FromSlash(componentTargetPath0157(manifest, "desktop")))
	return report, nil
}

// Preflight performs the same immutable package checks before Desktop exits.
// Do not accept a new trust policy or mutate installed component state here.
func preflightComponentPackage0114(packagePath, expectedSHA, currentDesktop string) error {
	if err := hashPackagePin0157(packagePath, expectedSHA, false); err != nil {
		return err
	}
	probe, err := os.MkdirTemp("", "launcher-component-preflight-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(probe)
	if err := extractComponentPackage0157(packagePath, probe); err != nil {
		return err
	}
	path, err := findComponentManifest0157(probe)
	if err != nil {
		return err
	}
	m, err := readComponentUpdateManifest0157(path)
	if err != nil {
		return err
	}
	if err := validateComponentUpdateManifest0157(m, filepath.Dir(path), false); err != nil {
		return err
	}
	if err := verifySignedComponentSet02310(path, m, false); err != nil {
		return err
	}
	root, bundle, err := componentUpdateInstallRoot0157(currentDesktop, "", m)
	if err != nil {
		return err
	}
	if err := checkComponentGeneration02311(root, m); err != nil {
		return err
	}
	if componentTrustRequired02312(m.ProductVersion) {
		policy, digest, _, err := loadComponentPolicy02312(path)
		if err != nil {
			return err
		}
		previous, err := readPolicyState02312(filepath.Join(root, ".launcher", "component-trust", "trust-state.json"))
		if err != nil {
			return err
		}
		key, err := hex.DecodeString(componentSetRootKey02312)
		if err != nil {
			return err
		}
		fingerprint := sha256.Sum256(key)
		if previous.Epoch > policy.Epoch || (previous.Epoch == policy.Epoch && previous.Epoch > 0 && previous.Digest != digest) || (previous.Epoch > 0 && previous.RootSHA256 != hex.EncodeToString(fingerprint[:])) {
			return errors.New("Предлагаемая политика доверия конфликтует с установленной")
		}
	}
	if m.Layout == "macos-app-bundle" {
		app := filepath.Dir(filepath.Dir(filepath.Dir(path)))
		if filepath.Base(app) != bundle {
			return errors.New("Несовместимое имя пакета macOS")
		}
		return verifyMacOSInstalledBundle0157(m, app, false)
	}
	return verifyComponentBinaries0157(m, filepath.Dir(path), false, false)
}

// Only restart an installation whose transaction journal and complete active
// component set have been verified. Never force a live updater lock.
func recoverFailedComponentUpdate0114(currentDesktop string) error {
	if currentDesktop == "" {
		return errors.New("Нет пути Desktop для восстановления")
	}
	desktop, err := filepath.Abs(currentDesktop)
	if err != nil {
		return err
	}
	root := filepath.Dir(desktop)
	if runtime.GOOS == "darwin" {
		root = filepath.Dir(filepath.Dir(filepath.Dir(root)))
	}
	u, err := newTransactionalUpdater0156(root)
	if err != nil {
		return err
	}
	if _, err := u.recover(false); err != nil {
		return err
	}
	if err := verifyRestartedComponentSet02310(root, desktop); err != nil {
		return err
	}
	state, present, err := readComponentUpdateStateOptional01510(filepath.Join(root, filepath.FromSlash(componentUpdateStateFile0157)))
	if err != nil {
		return err
	}
	if !present {
		return errors.New("Нет проверенного состояния Desktop")
	}
	base := root
	if runtime.GOOS == "darwin" {
		base = filepath.Dir(filepath.Dir(filepath.Dir(desktop)))
	}
	matched := false
	for _, item := range state.Components {
		if item.Component == "desktop" && filepath.Clean(filepath.Join(base, filepath.FromSlash(item.TargetPath))) == filepath.Clean(desktop) {
			matched = true
		}
	}
	if !matched {
		return errors.New("Исполняемый файл для перезапуска не входит в проверенный набор Desktop")
	}
	cmd := exec.Command(desktop)
	cmd.Dir = filepath.Dir(desktop)
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

func applyComponentPackage0157(packagePath, expectedSHA, deliveryPath, explicitRoot, currentDesktop string, waitPID int, restart, allowDevelopment bool) (map[string]any, error) {
	return applyComponentPackageWithTrustRoot0157(packagePath, expectedSHA, deliveryPath, explicitRoot, currentDesktop, waitPID, restart, allowDevelopment, componentSetRootKey02312)
}

// The CLI always supplies the compiled trust root. Only the internal self-test
// supplies a freshly generated root for its own temporary directory.
func applyComponentPackageWithTrustRoot0157(packagePath, expectedSHA, deliveryPath, explicitRoot, currentDesktop string, waitPID int, restart, allowDevelopment bool, trustedRoot string) (map[string]any, error) {
	selfTestRoot := trustedRoot != componentSetRootKey02312
	if selfTestRoot && (!allowDevelopment || restart || waitPID != 0 || explicitRoot == "" || deliveryPath != "" || expectedSHA != "") {
		return nil, errors.New("Временный корень доверия разрешён только для изолированной самопроверки компонентов")
	}
	if strings.TrimSpace(packagePath) == "" {
		return nil, errors.New("Для обновления компонентов необходим параметр --package")
	}
	if err := hashPackagePin0157(packagePath, expectedSHA, allowDevelopment); err != nil {
		return nil, err
	}
	if strings.TrimSpace(deliveryPath) != "" {
		if err := verifyPackageAgainstDelivery0157(deliveryPath, packagePath, expectedSHA); err != nil {
			return nil, err
		}
	}
	if waitPID > 0 {
		if err := waitForComponentParent0157(waitPID, 2*time.Minute); err != nil {
			return nil, err
		}
	}
	// Распаковывайте смежные пакеты в управляющем каталоге обновления назначения, чтобы все последующие промежуточные операции и переименования
	// происходили в одной файловой системе. По той же причине macOS требует окончательный корневой каталог перед распаковкой через ditto.
	probeDir, err := os.MkdirTemp("", "launcher-component-probe-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(probeDir)
	if err := extractComponentPackage0157(packagePath, probeDir); err != nil {
		return nil, err
	}
	probeManifestPath, err := findComponentManifest0157(probeDir)
	if err != nil {
		return nil, err
	}
	manifest, err := readComponentUpdateManifest0157(probeManifestPath)
	if err != nil {
		return nil, err
	}
	if selfTestRoot && (manifest.TrustMode != "development-self-test" || !componentTrustRequired02312(manifest.ProductVersion)) {
		return nil, errors.New("Временный корень доверия не разрешён для этого пакета")
	}
	if err := validateComponentUpdateManifest0157(manifest, filepath.Dir(probeManifestPath), allowDevelopment); err != nil {
		return nil, err
	}
	if err := verifySignedComponentSet02310(probeManifestPath, manifest, allowDevelopment); err != nil {
		return nil, err
	}
	root, liveBundle, err := componentUpdateInstallRoot0157(currentDesktop, explicitRoot, manifest)
	if err != nil {
		return nil, err
	}
	if err := checkComponentTrustSet02312(root, probeManifestPath, manifest, trustedRoot); err != nil {
		return nil, err
	}
	if err := checkComponentGeneration02311(root, manifest); err != nil {
		return nil, err
	}
	updater, err := newTransactionalUpdater0156(root)
	if err != nil {
		return nil, err
	}
	incomingRoot := filepath.Join(updater.controlDir, "component-incoming")
	if err := os.MkdirAll(incomingRoot, 0o700); err != nil {
		return nil, err
	}
	incoming, err := os.MkdirTemp(incomingRoot, "pkg-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(incoming) }()
	if err := extractComponentPackage0157(packagePath, incoming); err != nil {
		return nil, err
	}
	manifestPath, err := findComponentManifest0157(incoming)
	if err != nil {
		return nil, err
	}
	manifest, err = readComponentUpdateManifest0157(manifestPath)
	if err != nil {
		return nil, err
	}
	if selfTestRoot && (manifest.TrustMode != "development-self-test" || !componentTrustRequired02312(manifest.ProductVersion)) {
		return nil, errors.New("Временный корень доверия не разрешён для этого пакета")
	}
	if err := validateComponentUpdateManifest0157(manifest, filepath.Dir(manifestPath), allowDevelopment); err != nil {
		return nil, err
	}
	if err := verifySignedComponentSet02310(manifestPath, manifest, allowDevelopment); err != nil {
		return nil, err
	}
	if err := checkComponentTrustSet02312(root, manifestPath, manifest, trustedRoot); err != nil {
		return nil, err
	}
	if err := checkComponentGeneration02311(root, manifest); err != nil {
		return nil, err
	}
	if err := verifyComponentBinaries0157(manifest, filepath.Dir(manifestPath), false, allowDevelopment); err != nil && manifest.Layout == "adjacent-files" {
		return nil, fmt.Errorf("Проверка исполняемых файлов пакета компонентов: %w", err)
	}
	var report map[string]any
	if manifest.Layout == "macos-app-bundle" {
		report, err = applyMacOSComponentUpdate0157(manifest, manifestPath, root, liveBundle, allowDevelopment)
	} else {
		report, err = applyAdjacentComponentUpdate0157(manifest, filepath.Dir(manifestPath), root, currentDesktop, allowDevelopment)
	}
	if err != nil {
		return nil, err
	}
	if err := commitComponentGeneration02311(root, manifest); err != nil {
		return nil, fmt.Errorf("Набор компонентов зафиксирован; для сохранения поколения безопасности требуется восстановление: %w", err)
	}
	report["package"] = packagePath
	if expectedSHA != "" {
		report["packageSha256"] = strings.ToLower(expectedSHA)
	}
	if restart {
		executable, _ := report["restartExecutable"].(string)
		if strings.TrimSpace(executable) == "" {
			return nil, errors.New("Обновление компонентов зафиксировано, но исполняемый файл для перезапуска недоступен")
		}
		cmd := exec.Command(executable)
		cmd.Dir = filepath.Dir(executable)
		cmd.Stdin = nil
		cmd.Stdout = nil
		cmd.Stderr = nil
		if err := cmd.Start(); err != nil {
			return nil, fmt.Errorf("Обновление компонентов зафиксировано, но перезапуск Desktop не удался: %w", err)
		}
		report["restartedPid"] = cmd.Process.Pid
	}
	return report, nil
}

func runComponentUpdaterSelfTest0157() (map[string]any, error) {
	root, err := os.MkdirTemp("", "launcher-component-selftest-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(root)
	live := filepath.Join(root, "live")
	bundle := filepath.Join(root, "bundle")
	if err := os.MkdirAll(live, 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(bundle, 0o755); err != nil {
		return nil, err
	}
	for name, value := range map[string]string{"launcher-desktop": "old-desktop", "guard": "old-guard", "runtime": "old-runtime"} {
		if err := os.WriteFile(filepath.Join(live, name), []byte(value), 0o755); err != nil {
			return nil, err
		}
	}
	components := []componentUpdateArtifact0157{}
	for _, row := range []struct{ component, name, data string }{{"desktop", "launcher-desktop", "new-desktop"}, {"guard", "guard", "new-guard"}, {"runtime", "runtime", "new-runtime"}} {
		path := filepath.Join(bundle, row.name)
		if err := os.WriteFile(path, []byte(row.data), 0o755); err != nil {
			return nil, err
		}
		sum, size, err := hashFile(path)
		if err != nil {
			return nil, err
		}
		components = append(components, componentUpdateArtifact0157{Component: row.component, SourcePath: row.name, TargetPath: row.name, SHA256: sum, Size: size, Executable: true})
	}
	target, err := currentDeliveryTarget()
	if err != nil {
		return nil, err
	}
	fixtureVersion := version
	if !componentTrustRequired02312(fixtureVersion) {
		// Unversioned developer builds must still exercise the v2 trust path.
		fixtureVersion = "0.23.12"
	}
	var helpers []componentUpdateArtifact0157
	if componentCoordinationRequired02310(fixtureVersion) {
		helperPath := filepath.Join(bundle, "launcher-cli")
		if err := os.WriteFile(helperPath, []byte("new-updater"), 0o755); err != nil {
			return nil, err
		}
		h, sz, err := hashFile(helperPath)
		if err != nil {
			return nil, err
		}
		helpers = append(helpers, componentUpdateArtifact0157{Component: "updater", SourcePath: "launcher-cli", TargetPath: "launcher-cli", SHA256: h, Size: sz, Executable: true})
		if target.Platform == "windows" {
			sensorPath := filepath.Join(bundle, "guard-sensor.dll")
			if err := os.WriteFile(sensorPath, []byte("new-sensor"), 0o755); err != nil {
				return nil, err
			}
			h, sz, err := hashFile(sensorPath)
			if err != nil {
				return nil, err
			}
			components = append(components, componentUpdateArtifact0157{Component: "sensor", SourcePath: "guard-sensor.dll", TargetPath: "guard-sensor.dll", SHA256: h, Size: sz, Executable: true})
		}
	}
	manifest := componentUpdateManifest0157{SchemaVersion: "1.0", Product: "Launcher", ProductVersion: fixtureVersion, Platform: target.Platform, Architecture: target.Architecture, Layout: "adjacent-files", TrustMode: "development-self-test", Components: components, SupportFiles: helpers}
	if componentSecurityRequired02311(fixtureVersion) {
		manifest.SecurityGeneration = 1
	}
	if componentCoordinationRequired02310(fixtureVersion) {
		manifest.ComponentSet = builtInComponentProtocolSet02310(target.Platform)
	}
	if err := writeJSONFile(filepath.Join(bundle, componentUpdateManifestFile0157), manifest); err != nil {
		return nil, err
	}
	trustedRoot, err := signComponentSelfTestFixture02312(filepath.Join(bundle, componentUpdateManifestFile0157))
	if err != nil {
		return nil, err
	}
	report, err := applyComponentPackageWithTrustRoot0157(bundle, "", "", live, filepath.Join(live, "launcher-desktop"), 0, false, true, trustedRoot)
	if err != nil {
		return nil, err
	}
	trustState, err := readPolicyState02312(filepath.Join(live, ".launcher", "component-trust", "trust-state.json"))
	rootBytes, _ := hex.DecodeString(trustedRoot)
	rootFingerprint := sha256.Sum256(rootBytes)
	if err != nil || trustState.Epoch != 1 || trustState.RootSHA256 != hex.EncodeToString(rootFingerprint[:]) {
		return nil, fmt.Errorf("Самопроверка не сохранила делегированное доверие: %v", err)
	}
	watermark, err := loadComponentWatermark02311(live)
	if err != nil || watermark.Generation != manifest.SecurityGeneration || watermark.ManifestDigest != componentDigest02311(manifest) {
		return nil, fmt.Errorf("Самопроверка не сохранила поколение безопасности: %v", err)
	}
	for _, item := range components {
		if err := verifyUpdaterFile0156(filepath.Join(live, item.TargetPath), item.Size, item.SHA256); err != nil {
			return nil, err
		}
	}

	// На каждом CI-агенте проверяйте откат полной замены приложения. Дерево искусственное, но журнал,
	// переименования и механизм восстановления точно соответствуют производственному процессу macOS.
	treeRoot := filepath.Join(root, "tree-root")
	if err := os.MkdirAll(filepath.Join(treeRoot, "Launcher.app", "Contents", "MacOS"), 0o755); err != nil {
		return nil, err
	}
	oldDesktop := filepath.Join(treeRoot, "Launcher.app", "Contents", "MacOS", "launcher-desktop")
	if err := os.WriteFile(oldDesktop, []byte("old-tree-desktop"), 0o755); err != nil {
		return nil, err
	}
	treeUpdater, err := newTransactionalUpdater0156(treeRoot)
	if err != nil {
		return nil, err
	}
	stage := filepath.Join(treeUpdater.controlDir, "self-test-incoming", "Launcher.app")
	if err := os.MkdirAll(filepath.Join(stage, "Contents", "MacOS"), 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(stage, "Contents", "MacOS", "launcher-desktop"), []byte("new-tree-desktop"), 0o755); err != nil {
		return nil, err
	}
	if _, err := applyComponentTree0157(treeUpdater, "Launcher.app", stage, "0.15.6", version, func(string) error {
		return errors.New("Принудительно вызванная ошибка проверки дерева компонентов после обновления")
	}); err == nil {
		return nil, errors.New("Самопроверка дерева компонентов ожидала автоматического отката")
	}
	restored, err := os.ReadFile(oldDesktop)
	if err != nil || string(restored) != "old-tree-desktop" {
		return nil, fmt.Errorf("Самопроверка отката дерева компонентов не восстановила рабочее приложение: %w", err)
	}
	return map[string]any{"schemaVersion": "1.0", "toolVersion": version, "components": []string{"desktop", "guard", "runtime"}, "transaction": report, "macosTreeRollback": "ok", "delegatedTrust": "ok", "fixtureVersion": fixtureVersion, "status": "ok"}, nil
}

func parseWaitPID0157(value string) (int, error) {
	if strings.TrimSpace(value) == "" {
		return 0, nil
	}
	pid, err := strconv.Atoi(value)
	if err != nil || pid <= 0 {
		return 0, errors.New("Параметр --wait-pid должен быть положительным целым числом")
	}
	return pid, nil
}
