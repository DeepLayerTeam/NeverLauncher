package main

import (
	"archive/zip"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultMojangVersionManifest = "https://piston-meta.mojang.com/mc/game/version_manifest_v2.json"
	defaultMojangAssetBase       = "https://resources.download.minecraft.net"
	defaultMojangLibraryBase     = "https://libraries.minecraft.net"
	defaultLWJGLMavenBase        = "https://repo.maven.apache.org/maven2"
)

// Версия 0.17.0v1 расширяет реальную матрицу старых клиентов Legacy
// Vanilla, а не ограничивает её несколькими контрольными версиями.
// Эти ID используются материализатором, средой выполнения и проверками
// выпуска; незаметное удаление ID не поддерживается.
var legacyVanilla0170v1Releases = []string{
	"1.2.1", "1.2.2", "1.2.3", "1.2.4",
	"1.3.1",
	"1.4.2", "1.4.4", "1.4.5", "1.4.6",
	"1.5", "1.5.1",
	"1.6.1", "1.6.2",
	"1.7.2", "1.7.3", "1.7.4", "1.7.5", "1.7.6", "1.7.7", "1.7.8", "1.7.9",
	"1.8", "1.8.1", "1.8.2", "1.8.3", "1.8.4", "1.8.5", "1.8.6", "1.8.7", "1.8.8",
	"1.9", "1.9.1", "1.9.2", "1.9.3",
	"1.10", "1.10.1",
	"1.11", "1.11.1",
	"1.12", "1.12.1",
	"1.13", "1.13.1",
	"1.14", "1.14.1", "1.14.2", "1.14.3",
	"1.15", "1.15.1",
	"1.16", "1.16.1", "1.16.2", "1.16.3", "1.16.4",
}

var legacyVanilla0170v1ReleaseSet = func() map[string]struct{} {
	out := make(map[string]struct{}, len(legacyVanilla0170v1Releases))
	for _, release := range legacyVanilla0170v1Releases {
		out[release] = struct{}{}
	}
	return out
}()

// Версия 0.17.0v2 завершает матрицу перехода Java для Vanilla, включая каждый
// требуемый выпуск, ещё не сертифицированный в 0.16.6. Карта также является
// политикой запуска: подготовка и установка сервера отклоняют отсутствующие или
// противоречивые метаданные Mojang javaVersion до загрузки файлов клиента или сервера.
var java16_17Vanilla0170v2Releases = map[string]int{
	"1.17":   16,
	"1.18":   17,
	"1.18.1": 17,
	"1.19":   17,
	"1.19.1": 17,
	"1.19.2": 17,
	"1.19.3": 17,
	"1.20":   17,
	"1.20.3": 17,
}

// Версия 0.17.0v3 закрывает два пропуска в современной линейке Vanilla.
// Эти релизы используют стандартный производственный материализатор Mojang
// и установщик сервера, но закреплены здесь, чтобы отсутствие или подмена
// javaVersion приводили к отказу до загрузки игровых файлов.
var java21_25Vanilla0170v3Releases = map[string]int{
	"1.21.11": 21,
	"26.2":    25,
}

type vanillaTarget struct {
	OS   string `json:"os"`
	Arch string `json:"arch"`
}

type vanillaInstallOptions struct {
	MinecraftVersion string
	ClientDir        string
	VersionManifest  string
	AssetBaseURL     string
	LibraryBaseURL   string
	Targets          []vanillaTarget
	Workers          int
	StrictUpstream   bool
	SharedCacheDir   string
	HTTPClient       *http.Client
}

type vanillaDownloadTask struct {
	Path          string
	URL           string
	SHA1          string
	Size          int64
	Kind          string
	TargetOS      []string
	NativeExclude []string
	NativeTargets []vanillaTarget
}

type vanillaDownloadedFile struct {
	Path           string   `json:"path"`
	Kind           string   `json:"kind"`
	Size           int64    `json:"size"`
	SHA1           string   `json:"sha1,omitempty"`
	SHA256         string   `json:"sha256"`
	TargetOS       []string `json:"targetOs,omitempty"`
	Cached         bool     `json:"cached"`
	SharedCacheHit bool     `json:"sharedCacheHit,omitempty"`
	Resumed        bool     `json:"resumed,omitempty"`
	Quarantined    bool     `json:"quarantinedPrevious,omitempty"`
}

type vanillaInstallResult struct {
	SchemaVersion     string                  `json:"schemaVersion"`
	ToolVersion       string                  `json:"toolVersion"`
	MinecraftVersion  string                  `json:"minecraftVersion"`
	ReleaseType       string                  `json:"releaseType"`
	ClientDir         string                  `json:"clientDir"`
	JavaMajorVersion  int                     `json:"javaMajorVersion"`
	MainClass         string                  `json:"mainClass"`
	AssetIndex        string                  `json:"assetIndex"`
	Targets           []vanillaTarget         `json:"targets"`
	Downloaded        int                     `json:"downloaded"`
	Cached            int                     `json:"cached"`
	SharedCacheHits   int                     `json:"sharedCacheHits,omitempty"`
	TotalBytes        int64                   `json:"totalBytes"`
	Files             []vanillaDownloadedFile `json:"files"`
	MetadataPath      string                  `json:"metadataPath"`
	MetadataSource    string                  `json:"metadataSource"`
	UpstreamRecovered bool                    `json:"upstreamRecovered"`
	Status            string                  `json:"status"`
}

type vanillaServerInstallResult struct {
	SchemaVersion     string `json:"schemaVersion"`
	ToolVersion       string `json:"toolVersion"`
	MinecraftVersion  string `json:"minecraftVersion"`
	ReleaseType       string `json:"releaseType"`
	JavaMajorVersion  int    `json:"javaMajorVersion"`
	ServerDir         string `json:"serverDir"`
	ServerJar         string `json:"serverJar"`
	MetadataPath      string `json:"metadataPath"`
	Size              int64  `json:"size"`
	SHA1              string `json:"sha1"`
	SHA256            string `json:"sha256"`
	Cached            bool   `json:"cached"`
	MetadataSource    string `json:"metadataSource"`
	UpstreamRecovered bool   `json:"upstreamRecovered"`
	Status            string `json:"status"`
}

type mojangLogging struct {
	Client *mojangLoggingClient `json:"client"`
}

type mojangLoggingClient struct {
	Argument string         `json:"argument"`
	File     MojangDownload `json:"file"`
}

type vanillaVersionMetadata struct {
	MojangVersionFile
	Logging mojangLogging `json:"logging"`
}

type vanillaAssetIndex struct {
	MojangAssetIndex
	Virtual        bool `json:"virtual"`
	MapToResources bool `json:"map_to_resources"`
}

type vanillaTaskResult struct {
	File vanillaDownloadedFile
	Err  error
}

func handleRuntimeVanillaInstall(args []string) error {
	minecraftVersion := flagValue(args, "--minecraft", "latest-release")
	clientDir := flagValue(args, "--client-dir", filepath.Join(".launcher", "vanilla", minecraftVersion))
	lock, err := acquireCompatibilityMaterializationLock(clientDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	workers, err := strconv.Atoi(flagValue(args, "--workers", "12"))
	if err != nil || workers < 1 || workers > 64 {
		return errors.New("--workers должен быть числом от 1 до 64")
	}
	targets, err := parseVanillaTargets(flagValue(args, "--target", currentVanillaTarget().OS+"/"+currentVanillaTarget().Arch))
	if err != nil {
		return err
	}
	strict := !strings.EqualFold(flagValue(args, "--strict-upstream", "true"), "false")
	result, err := installVanilla(context.Background(), vanillaInstallOptions{
		MinecraftVersion: minecraftVersion,
		ClientDir:        clientDir,
		VersionManifest:  flagValue(args, "--version-manifest", defaultMojangVersionManifest),
		AssetBaseURL:     flagValue(args, "--asset-base-url", defaultMojangAssetBase),
		LibraryBaseURL:   flagValue(args, "--library-base-url", defaultMojangLibraryBase),
		Targets:          targets,
		Workers:          workers,
		StrictUpstream:   strict,
		SharedCacheDir:   flagValue(args, "--shared-cache-dir", ""),
	})
	if err != nil {
		return err
	}
	out := flagValue(args, "--output", "")
	return writeOrPrintJSON(out, result)
}

func handleRuntimeVanillaPackage(args []string) error {
	minecraftVersion := flagValue(args, "--minecraft", "latest-release")
	clientDir := flagValue(args, "--client-dir", filepath.Join(".launcher", "vanilla", minecraftVersion))
	lock, err := acquireCompatibilityMaterializationLock(clientDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	targets, err := parseVanillaTargets(flagValue(args, "--target", currentVanillaTarget().OS+"/"+currentVanillaTarget().Arch))
	if err != nil {
		return err
	}
	workers, err := strconv.Atoi(flagValue(args, "--workers", "12"))
	if err != nil || workers < 1 || workers > 64 {
		return errors.New("--workers должен быть числом от 1 до 64")
	}
	result, err := installVanilla(context.Background(), vanillaInstallOptions{
		MinecraftVersion: minecraftVersion,
		ClientDir:        clientDir,
		VersionManifest:  flagValue(args, "--version-manifest", defaultMojangVersionManifest),
		AssetBaseURL:     flagValue(args, "--asset-base-url", defaultMojangAssetBase),
		LibraryBaseURL:   flagValue(args, "--library-base-url", defaultMojangLibraryBase),
		Targets:          targets,
		Workers:          workers,
		StrictUpstream:   !strings.EqualFold(flagValue(args, "--strict-upstream", "true"), "false"),
		SharedCacheDir:   flagValue(args, "--shared-cache-dir", ""),
	})
	if err != nil {
		return err
	}
	releaseVersion := flagValue(args, "--version", result.MinecraftVersion)
	pkg, err := buildClientPackage(clientDir, flagValue(args, "--project", "demo-project"), flagValue(args, "--profile", "vanilla"), flagValue(args, "--channel", "stable"), releaseVersion, flagValue(args, "--base-url", ""))
	if err != nil {
		return err
	}
	pkg["status"] = "materialized-and-packaged"
	pkg["vanilla"] = result
	pkg["manifestSettings"] = map[string]any{
		"minecraft": map[string]any{"version": result.MinecraftVersion, "loader": "vanilla"},
		"runtime": map[string]any{
			"java":   map[string]any{"majorVersion": result.JavaMajorVersion, "distribution": "temurin", "allowCustomPath": true},
			"launch": map[string]any{"classpathStrategy": "compatibility", "versionMetadataPath": result.MetadataPath, "nativesDirectory": "natives", "offlineMode": true},
		},
		"directories": map[string]any{"game": ".", "assets": "assets", "libraries": "libraries", "natives": "natives"},
	}
	out := flagValue(args, "--output", "client-package.json")
	return writeOrPrintJSON(out, pkg)
}

func handleRuntimeVanillaServer(args []string) error {
	minecraftVersion := flagValue(args, "--minecraft", "latest-release")
	serverDir := flagValue(args, "--server-dir", filepath.Join(".launcher", "vanilla-server", minecraftVersion))
	lock, err := acquireCompatibilityMaterializationLock(serverDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	result, err := installVanillaServer(context.Background(), minecraftVersion, serverDir, flagValue(args, "--version-manifest", defaultMojangVersionManifest), nil)
	if err != nil {
		return err
	}
	return writeOrPrintJSON(flagValue(args, "--output", ""), result)
}

func installVanillaServer(ctx context.Context, requestedVersion, serverDir, versionManifest string, client *http.Client) (vanillaServerInstallResult, error) {
	if strings.TrimSpace(serverDir) == "" {
		return vanillaServerInstallResult{}, errors.New("Установка сервера Vanilla требует serverDir")
	}
	if strings.TrimSpace(versionManifest) == "" {
		versionManifest = defaultMojangVersionManifest
	}
	if client == nil {
		client = secureHTTPClient()
	}
	if err := os.MkdirAll(serverDir, 0o755); err != nil {
		return vanillaServerInstallResult{}, fmt.Errorf("не удалось создать serverDir: %w", err)
	}

	resolved, err := resolveVanillaMetadataWithRecovery(ctx, client, serverDir, versionManifest, requestedVersion)
	if err != nil {
		return vanillaServerInstallResult{}, err
	}
	selected := resolved.Selected
	selectedID := selected.ID
	versionBytes := resolved.Bytes
	var metadata vanillaVersionMetadata
	if err := json.Unmarshal(versionBytes, &metadata); err != nil {
		return vanillaServerInstallResult{}, fmt.Errorf("version.json %s повреждён: %w", selectedID, err)
	}
	if metadata.ID == "" {
		metadata.ID = selectedID
	}
	if metadata.ID != selectedID {
		return vanillaServerInstallResult{}, fmt.Errorf("Несовпадение идентификатора version.json: ожидался %s, получен %s", selectedID, metadata.ID)
	}
	javaMajor, err := javaMajorFromVersion(selectedID, metadata.MojangVersionFile)
	if err != nil {
		return vanillaServerInstallResult{}, err
	}
	serverDownload, ok := metadata.Downloads["server"]
	if !ok || strings.TrimSpace(serverDownload.URL) == "" || strings.TrimSpace(serverDownload.SHA1) == "" || serverDownload.Size <= 0 {
		return vanillaServerInstallResult{}, fmt.Errorf("В version.json для Minecraft %s отсутствуют проверяемые сведения downloads.server", selectedID)
	}

	metadataPath, err := secureClientDestination(serverDir, "version.json")
	if err != nil {
		return vanillaServerInstallResult{}, err
	}
	if err := writeAtomicBytes(metadataPath, versionBytes, 0o644); err != nil {
		return vanillaServerInstallResult{}, err
	}
	serverPath, err := secureClientDestination(serverDir, "server.jar")
	if err != nil {
		return vanillaServerInstallResult{}, err
	}
	serverBytes, cached, _, err := fetchVerifiedBytesWithLocalCache(ctx, client, serverDir, "server.jar", serverDownload.URL, serverDownload.SHA1, serverDownload.Size, 512<<20)
	if err != nil {
		return vanillaServerInstallResult{}, fmt.Errorf("Серверный файл server.jar версии %s: %w", selectedID, err)
	}
	h256 := sha256.Sum256(serverBytes)
	return vanillaServerInstallResult{
		SchemaVersion: "1.0", ToolVersion: version, MinecraftVersion: selectedID, ReleaseType: selected.Type,
		JavaMajorVersion: javaMajor, ServerDir: filepath.Clean(serverDir), ServerJar: filepath.ToSlash(serverPath),
		MetadataPath: filepath.ToSlash(metadataPath), Size: int64(len(serverBytes)), SHA1: strings.ToLower(serverDownload.SHA1),
		SHA256: hex.EncodeToString(h256[:]), Cached: cached, MetadataSource: map[bool]string{true: "verified-cache", false: "upstream"}[resolved.Recovered], UpstreamRecovered: resolved.Recovered, Status: "installed-and-verified",
	}, nil
}

func installVanilla(ctx context.Context, opts vanillaInstallOptions) (vanillaInstallResult, error) {
	var cacheErr error
	ctx, cacheErr = sharedArtifactsContext0277(ctx, opts.SharedCacheDir, opts.ClientDir)
	if cacheErr != nil {
		return vanillaInstallResult{}, cacheErr
	}
	if strings.TrimSpace(opts.ClientDir) == "" {
		return vanillaInstallResult{}, errors.New("Установка клиента Vanilla требует clientDir")
	}
	if opts.VersionManifest == "" {
		opts.VersionManifest = defaultMojangVersionManifest
	}
	if opts.AssetBaseURL == "" {
		opts.AssetBaseURL = defaultMojangAssetBase
	}
	if opts.LibraryBaseURL == "" {
		opts.LibraryBaseURL = defaultMojangLibraryBase
	}
	if len(opts.Targets) == 0 {
		opts.Targets = []vanillaTarget{currentVanillaTarget()}
	}
	if opts.Workers <= 0 {
		opts.Workers = 12
	}
	client := opts.HTTPClient
	if client == nil {
		client = secureHTTPClient()
	}
	if err := os.MkdirAll(opts.ClientDir, 0o755); err != nil {
		return vanillaInstallResult{}, fmt.Errorf("не удалось создать clientDir: %w", err)
	}

	resolved, err := resolveVanillaMetadataWithRecovery(ctx, client, opts.ClientDir, opts.VersionManifest, opts.MinecraftVersion)
	if err != nil {
		return vanillaInstallResult{}, err
	}
	selected := resolved.Selected
	selectedID := selected.ID
	versionBytes := resolved.Bytes
	if err := factoryRecorderFromContext0271(ctx).recordSource(factorySource0271{Path: filepath.ToSlash(filepath.Join("versions", selectedID, selectedID+".json")), Kind: "version-metadata", URL: selected.URL, SHA1: selected.SHA1, SHA256: sha256HexBytes(versionBytes), Size: int64(len(versionBytes))}); err != nil {
		return vanillaInstallResult{}, err
	}
	var metadata vanillaVersionMetadata
	if err := json.Unmarshal(versionBytes, &metadata); err != nil {
		return vanillaInstallResult{}, fmt.Errorf("version.json %s повреждён: %w", selectedID, err)
	}
	if metadata.ID == "" {
		metadata.ID = selectedID
	}
	if metadata.ID != selectedID {
		return vanillaInstallResult{}, fmt.Errorf("Несовпадение идентификатора version.json: ожидался %s, получен %s", selectedID, metadata.ID)
	}
	if metadata.MainClass == "" {
		return vanillaInstallResult{}, errors.New("version.json не содержит mainClass")
	}
	javaMajor, err := javaMajorFromVersion(selectedID, metadata.MojangVersionFile)
	if err != nil {
		return vanillaInstallResult{}, err
	}
	if err := validateVanillaLaunchMetadata(metadata); err != nil {
		return vanillaInstallResult{}, err
	}
	if err := validateVanillaLibraryConflicts0277(metadata.Libraries, opts.Targets); err != nil {
		return vanillaInstallResult{}, err
	}
	clientDownload, ok := metadata.Downloads["client"]
	if !ok || clientDownload.URL == "" || clientDownload.SHA1 == "" || clientDownload.Size <= 0 {
		return vanillaInstallResult{}, errors.New("В version.json отсутствуют проверяемые сведения downloads.client")
	}

	versionRel := filepath.ToSlash(filepath.Join("versions", selectedID, selectedID+".json"))
	versionPath, err := secureClientDestination(opts.ClientDir, versionRel)
	if err != nil {
		return vanillaInstallResult{}, err
	}
	if err := writeAtomicBytes(versionPath, versionBytes, 0o644); err != nil {
		return vanillaInstallResult{}, err
	}

	tasks := map[string]vanillaDownloadTask{}
	addTask := func(task vanillaDownloadTask) error {
		task.Path = filepath.ToSlash(filepath.Clean(filepath.FromSlash(task.Path)))
		if err := validateVanillaRelativePath(task.Path); err != nil {
			return err
		}
		if task.URL == "" {
			return fmt.Errorf("%s: отсутствует URL", task.Path)
		}
		if opts.StrictUpstream && task.SHA1 == "" {
			return fmt.Errorf("%s: Метаданные поставщика не содержат SHA-1; отключить строгую проверку можно только явно", task.Path)
		}
		if prev, exists := tasks[task.Path]; exists {
			if prev.URL != task.URL || prev.Kind != task.Kind || (!strings.EqualFold(prev.SHA1, task.SHA1) && prev.SHA1 != "" && task.SHA1 != "") || (prev.Size > 0 && task.Size > 0 && prev.Size != task.Size) || !equalStringSets0277(prev.NativeExclude, task.NativeExclude) {
				return fmt.Errorf("Конфликт артефакта исходного репозитория %s", task.Path)
			}
			prev.TargetOS = unionStrings(prev.TargetOS, task.TargetOS)
			prev.NativeTargets = unionNativeTargets0277(prev.NativeTargets, task.NativeTargets)
			tasks[task.Path] = prev
			return nil
		}
		tasks[task.Path] = task
		return nil
	}

	if err := addTask(vanillaDownloadTask{Path: filepath.ToSlash(filepath.Join("versions", selectedID, selectedID+".jar")), URL: clientDownload.URL, SHA1: clientDownload.SHA1, Size: clientDownload.Size, Kind: "client"}); err != nil {
		return vanillaInstallResult{}, err
	}

	targetSet := map[string]vanillaTarget{}
	for _, target := range opts.Targets {
		normalized, err := normalizeVanillaTarget(target)
		if err != nil {
			return vanillaInstallResult{}, err
		}
		targetSet[normalized.OS+"/"+normalized.Arch] = normalized
	}
	opts.Targets = opts.Targets[:0]
	for _, target := range targetSet {
		opts.Targets = append(opts.Targets, target)
	}
	sort.Slice(opts.Targets, func(i, j int) bool {
		return opts.Targets[i].OS+opts.Targets[i].Arch < opts.Targets[j].OS+opts.Targets[j].Arch
	})

	for _, lib := range metadata.Libraries {
		applicableTargets := make([]string, 0, len(opts.Targets))
		for _, target := range opts.Targets {
			if rulesAllowTarget(lib.Rules, target) && libraryArtifactAppliesToTarget(lib.Name, target) {
				applicableTargets = append(applicableTargets, target.OS)
			}
		}
		if len(applicableTargets) == 0 {
			continue
		}
		artifact := lib.Downloads.Artifact
		hasArtifact := hasMojangDownloadDescriptor(artifact)
		// Старые метаданные Mojang содержат записи только с классификаторами,
		// например lwjgl-platform/jinput-platform. Это контейнеры нативных
		// библиотек, а не JAR для classpath. Синтез JAR из координат Maven
		// создаёт несуществующий у издателя файл и ломает 1.7.x/1.8.x.
		if !hasArtifact && len(lib.Downloads.Classifiers) == 0 {
			if opts.StrictUpstream {
				return vanillaInstallResult{}, fmt.Errorf("Библиотека %s: в метаданных Mojang нет артефакта, поддающегося проверке", lib.Name)
			}
			artifact.Path = strings.TrimPrefix(localMavenPath(lib.Name), "/")
			hasArtifact = true
		}
		if hasArtifact {
			artifactPath := strings.TrimSpace(artifact.Path)
			if artifactPath == "" && strings.TrimSpace(lib.Name) != "" {
				artifactPath = strings.TrimPrefix(localMavenPath(lib.Name), "/")
			}
			artifactURL := strings.TrimSpace(artifact.URL)
			if artifactURL == "" {
				base := strings.TrimSpace(lib.URL)
				if base == "" {
					base = opts.LibraryBaseURL
				}
				artifactURL = strings.TrimRight(base, "/") + "/" + strings.TrimLeft(artifactPath, "/")
			}
			// В современных метаданных Mojang нативные координаты Maven используют
			// downloads.artifact вместо downloads.classifiers + natives. Такие архивы
			// нужно распаковывать в выбранный каталог нативных библиотек: обработка
			// как обычных classpath-библиотек теряет все нативные зависимости.
			if isClassifiedNativeLibrary(lib.Name) {
				for _, target := range opts.Targets {
					if !rulesAllowTarget(lib.Rules, target) || !libraryArtifactAppliesToTarget(lib.Name, target) {
						continue
					}
					t := target
					if err := addTask(vanillaDownloadTask{Path: "libraries/" + strings.TrimPrefix(filepath.ToSlash(artifactPath), "libraries/"), URL: artifactURL, SHA1: artifact.SHA1, Size: artifact.Size, Kind: "native-archive", TargetOS: []string{target.OS}, NativeExclude: extractExcludes(lib.Extract), NativeTargets: []vanillaTarget{t}}); err != nil {
						return vanillaInstallResult{}, fmt.Errorf("Нативная библиотека %s: %w", lib.Name, err)
					}
				}
			} else if err := addTask(vanillaDownloadTask{Path: "libraries/" + strings.TrimPrefix(filepath.ToSlash(artifactPath), "libraries/"), URL: artifactURL, SHA1: artifact.SHA1, Size: artifact.Size, Kind: "library", TargetOS: uniqueStrings(applicableTargets)}); err != nil {
				return vanillaInstallResult{}, fmt.Errorf("Библиотека %s: %w", lib.Name, err)
			}
		}
		for _, target := range opts.Targets {
			if !rulesAllowTarget(lib.Rules, target) || !libraryArtifactAppliesToTarget(lib.Name, target) {
				continue
			}
			// Некоторые манифесты Mojang 26.x вообще не содержат Linux
			// ARM64-классификаторов, хотя модули LWJGL для Java перечислены. Не
			// подставляйте бинарники x86_64. Найдите соответствующий официальный
			// нативный артефакт Maven Central и проверьте опубликованную контрольную
			// сумму до включения в адресуемый по содержимому пакет клиента.
			if nativeRel, ok := lwjglLinuxARM64Fallback(lib.Name, target); ok {
				if !mojangHasARM64Native(lib, metadata.Libraries) {
					nativeRel, upstream, sha, err := resolveLWJGLARM64Native(ctx, client, lib.Name, nativeRel)
					if err != nil {
						return vanillaInstallResult{}, fmt.Errorf("Контрольная сумма LWJGL Linux ARM64 для %s: %w", lib.Name, err)
					}
					t := target
					if err := addTask(vanillaDownloadTask{Path: "libraries/" + nativeRel, URL: upstream, SHA1: sha, Kind: "native-archive", TargetOS: []string{target.OS}, NativeTargets: []vanillaTarget{t}}); err != nil {
						return vanillaInstallResult{}, fmt.Errorf("LWJGL для Linux ARM64 (%s): %w", lib.Name, err)
					}
				}
			}
			classifierTemplate := nativeClassifierForTarget(lib.Natives, target.OS)
			if classifierTemplate == "" {
				continue
			}
			classifier := strings.ReplaceAll(classifierTemplate, "${arch}", nativeArchForTarget(target.Arch))
			native, ok := lib.Downloads.Classifiers[classifier]
			if !ok {
				return vanillaInstallResult{}, fmt.Errorf("Для библиотеки %s отсутствует классификатор %s", lib.Name, classifier)
			}
			nativePath := strings.TrimSpace(native.Path)
			if nativePath == "" {
				nativePath = strings.TrimPrefix(localMavenPath(lib.Name+":"+classifier), "/")
			}
			nativeURL := strings.TrimSpace(native.URL)
			if nativeURL == "" {
				base := strings.TrimSpace(lib.URL)
				if base == "" {
					base = opts.LibraryBaseURL
				}
				nativeURL = strings.TrimRight(base, "/") + "/" + strings.TrimLeft(nativePath, "/")
			}
			t := target
			if err := addTask(vanillaDownloadTask{Path: "libraries/" + strings.TrimPrefix(filepath.ToSlash(nativePath), "libraries/"), URL: nativeURL, SHA1: native.SHA1, Size: native.Size, Kind: "native-archive", TargetOS: []string{target.OS}, NativeExclude: extractExcludes(lib.Extract), NativeTargets: []vanillaTarget{t}}); err != nil {
				return vanillaInstallResult{}, fmt.Errorf("Нативный компонент %s: %w", lib.Name, err)
			}
		}
	}

	assetIndexID := strings.TrimSpace(metadata.AssetIndex.ID)
	if assetIndexID == "" {
		assetIndexID = strings.TrimSpace(metadata.Assets)
	}
	if assetIndexID == "" || metadata.AssetIndex.URL == "" || metadata.AssetIndex.SHA1 == "" {
		return vanillaInstallResult{}, errors.New("version.json не содержит проверяемый assetIndex")
	}
	assetIndexPath := filepath.ToSlash(filepath.Join("assets", "indexes", assetIndexID+".json"))
	assetBytes, assetIndexCached, assetIndexQuarantined, err := fetchVerifiedBytesWithLocalCache(ctx, client, opts.ClientDir, assetIndexPath, metadata.AssetIndex.URL, metadata.AssetIndex.SHA1, metadata.AssetIndex.Size, 64<<20)
	if err != nil {
		return vanillaInstallResult{}, fmt.Errorf("Индекс игровых ресурсов: %w", err)
	}
	if err := factoryRecorderFromContext0271(ctx).recordSource(factorySource0271{Path: assetIndexPath, Kind: "asset-index", URL: metadata.AssetIndex.URL, SHA1: metadata.AssetIndex.SHA1, SHA256: sha256HexBytes(assetBytes), Size: int64(len(assetBytes))}); err != nil {
		return vanillaInstallResult{}, err
	}
	var assets vanillaAssetIndex
	if err := json.Unmarshal(assetBytes, &assets); err != nil {
		return vanillaInstallResult{}, fmt.Errorf("Индекс игровых ресурсов повреждён: %w", err)
	}
	for name, object := range assets.Objects {
		if err := validateAssetLogicalPath(name); err != nil {
			return vanillaInstallResult{}, err
		}
		if err := validateSHA1Hex(object.Hash); err != nil || object.Size < 0 {
			return vanillaInstallResult{}, fmt.Errorf("Игровой ресурс %q содержит некорректные хеш или размер", name)
		}
		objectURL := strings.TrimRight(opts.AssetBaseURL, "/") + "/" + object.Hash[:2] + "/" + object.Hash
		objectPath := filepath.ToSlash(filepath.Join("assets", "objects", object.Hash[:2], object.Hash))
		if err := addTask(vanillaDownloadTask{Path: objectPath, URL: objectURL, SHA1: object.Hash, Size: object.Size, Kind: "asset"}); err != nil {
			return vanillaInstallResult{}, err
		}
	}

	if metadata.Logging.Client != nil && metadata.Logging.Client.File.ID != "" {
		logging := metadata.Logging.Client.File
		if logging.URL == "" || logging.SHA1 == "" {
			return vanillaInstallResult{}, errors.New("logging.client.file не содержит проверяемый URL/SHA1")
		}
		if err := addTask(vanillaDownloadTask{Path: filepath.ToSlash(filepath.Join("assets", "log_configs", logging.ID)), URL: logging.URL, SHA1: logging.SHA1, Size: logging.Size, Kind: "logging"}); err != nil {
			return vanillaInstallResult{}, err
		}
	}

	taskList := make([]vanillaDownloadTask, 0, len(tasks))
	for _, task := range tasks {
		taskList = append(taskList, task)
	}
	sort.Slice(taskList, func(i, j int) bool { return taskList[i].Path < taskList[j].Path })
	downloadedFiles, err := runVanillaDownloads(ctx, client, opts.ClientDir, taskList, opts.Workers)
	if err != nil {
		return vanillaInstallResult{}, err
	}

	// Локальные файлы метаданных тоже являются входами доверенной проверки; включайте их окончательный SHA-256 в отчёт.
	metadataHash := sha256.Sum256(versionBytes)
	downloadedFiles = append(downloadedFiles, vanillaDownloadedFile{Path: filepath.ToSlash(filepath.Join("versions", selectedID, selectedID+".json")), Kind: "version-metadata", Size: int64(len(versionBytes)), SHA1: selected.SHA1, SHA256: hex.EncodeToString(metadataHash[:]), Cached: resolved.Recovered, Resumed: resolved.Recovered})
	assetHash := sha256.Sum256(assetBytes)
	downloadedFiles = append(downloadedFiles, vanillaDownloadedFile{Path: assetIndexPath, Kind: "asset-index", Size: int64(len(assetBytes)), SHA1: metadata.AssetIndex.SHA1, SHA256: hex.EncodeToString(assetHash[:]), Cached: assetIndexCached, Quarantined: assetIndexQuarantined})

	nativeTasks := make([]vanillaDownloadTask, 0)
	for _, task := range taskList {
		if task.Kind == "native-archive" && len(task.NativeTargets) != 0 {
			nativeTasks = append(nativeTasks, task)
		}
	}
	nativeByTarget := map[string][]vanillaDownloadTask{}
	for _, task := range nativeTasks {
		for _, target := range task.NativeTargets {
			key := target.OS + "/" + target.Arch
			nativeByTarget[key] = append(nativeByTarget[key], task)
		}
	}
	// Сгенерированные нативные библиотеки публикуются транзакционно для каждой
	// пары ОС и архитектуры. Поэтому ошибка распаковки сохраняет ранее проверенный
	// каталог, не открывая следующему запуску наполовину записанное дерево.
	for _, target := range opts.Targets {
		key := target.OS + "/" + target.Arch
		finalRel := filepath.ToSlash(filepath.Join("natives", target.OS, target.Arch))
		finalDir, err := secureClientDestination(opts.ClientDir, finalRel)
		if err != nil {
			return vanillaInstallResult{}, err
		}
		stagingRel := filepath.ToSlash(filepath.Join("natives", fmt.Sprintf(".staging-%s-%s-%d-%d", target.OS, target.Arch, os.Getpid(), time.Now().UnixNano())))
		stagingDir, err := secureClientDestination(opts.ClientDir, stagingRel)
		if err != nil {
			return vanillaInstallResult{}, err
		}
		if err := os.MkdirAll(stagingDir, 0o755); err != nil {
			return vanillaInstallResult{}, fmt.Errorf("Подготовка нативного компонента %s: %w", key, err)
		}
		publishFiles := make([]vanillaDownloadedFile, 0)
		// Два проверенных нативных архива могут содержать одинаковый бинарный файл. Для
		// совпадающего пути оставляйте одну запись пакета, а конфликтующие байты отклоняйте,
		// иначе клиент не сможет пройти проверку пакета.
		publishedNative := make(map[string]vanillaDownloadedFile)
		failed := false
		for _, task := range nativeByTarget[key] {
			archivePath := filepath.Join(opts.ClientDir, filepath.FromSlash(task.Path))
			extracted, err := extractNativeJar(archivePath, stagingDir, task.NativeExclude)
			if err != nil {
				_ = os.RemoveAll(stagingDir)
				return vanillaInstallResult{}, fmt.Errorf("Распаковка нативного компонента %s: %w", task.Path, err)
			}
			// Архивы LWJGL для нативного ARM64 содержат разделяемые объекты
			// в linux/arm64/org/lwjgl/*.so. В отличие от классификаторов,
			// явно перечисленных Mojang, эти дополнительные архивы отсутствуют
			// в classpath JVM; поэтому также создавайте безопасные плоские
			// псевдонимы для java.library.path / org.lwjgl.librarypath.
			if target.OS == "linux" && target.Arch == "aarch64" && isLWJGLARM64NativeArchive(task.Path) {
				aliases, aliasErr := flattenLWJGLARM64Natives(stagingDir, extracted)
				if aliasErr != nil {
					_ = os.RemoveAll(stagingDir)
					return vanillaInstallResult{}, fmt.Errorf("Псевдонимы LWJGL ARM64: %w", aliasErr)
				}
				extracted = append(extracted, aliases...)
			}
			// Современный classifier Windows Mojang размещает DLL в
			// windows/{x64,arm64}/org/lwjgl/, хотя java.library.path и
			// org.lwjgl.librarypath указывают на корень платформенных natives.
			// Создавайте плоские копии с точным содержимым, чтобы JVM загрузила
			// подписанный нативный файл пакета вместо извлечения другой DLL.
			if target.OS == "windows" && strings.HasPrefix(task.Path, "libraries/org/lwjgl/") && strings.Contains(task.Path, "-natives-windows") {
				aliases, aliasErr := flattenLWJGLWindowsNatives(stagingDir, extracted, target.Arch)
				if aliasErr != nil {
					_ = os.RemoveAll(stagingDir)
					return vanillaInstallResult{}, fmt.Errorf("Псевдонимы LWJGL Windows: %w", aliasErr)
				}
				extracted = append(extracted, aliases...)
			}
			// Нативные библиотеки macOS LWJGL могут находиться в macos/{arch}/org/lwjgl.
			// Создавайте побайтово идентичные алиасы в корне java.library.path, как уже
			// делается для Windows и Linux ARM64.
			if target.OS == "osx" && strings.HasPrefix(task.Path, "libraries/org/lwjgl/") && (strings.Contains(task.Path, "-natives-macos") || strings.Contains(task.Path, "-natives-osx")) {
				aliases, aliasErr := flattenLWJGLMacOSNatives(stagingDir, extracted, target.Arch)
				if aliasErr != nil {
					_ = os.RemoveAll(stagingDir)
					return vanillaInstallResult{}, fmt.Errorf("Псевдонимы LWJGL macOS: %w", aliasErr)
				}
				extracted = append(extracted, aliases...)
			}
			for _, rel := range extracted {
				full := filepath.Join(stagingDir, filepath.FromSlash(rel))
				sum, size, err := hashFile(full)
				if err != nil {
					failed = true
					break
				}
				file := vanillaDownloadedFile{Path: filepath.ToSlash(filepath.Join("natives", target.OS, target.Arch, rel)), Kind: "native", Size: size, SHA256: sum, TargetOS: []string{target.OS}, Cached: false}
				if previous, exists := publishedNative[file.Path]; exists {
					if previous.Size != file.Size || previous.SHA256 != file.SHA256 {
						_ = os.RemoveAll(stagingDir)
						return vanillaInstallResult{}, fmt.Errorf("Нативный файл изменился при распаковке: %s", file.Path)
					}
					continue
				}
				publishedNative[file.Path] = file
				publishFiles = append(publishFiles, file)
			}
			if failed {
				break
			}
		}
		// JNA обычно извлекает libjnidispatch во временный файл и удаляет
		// его после dlopen. Guard запрещает удалённые исполняемые отображения.
		// Сохраняем точный модуль из уже проверенного JAR в подписываемом дереве.
		if !failed && target.OS == "linux" && (target.Arch == "x86_64" || target.Arch == "aarch64") {
			for _, task := range taskList {
				version := linuxJNAVersion(task.Path)
				if task.Kind != "library" || version == "" || !containsString(task.TargetOS, target.OS) {
					continue
				}
				archivePath := filepath.Join(opts.ClientDir, filepath.FromSlash(task.Path))
				if ok, _, _ := existingFileMatchesSHA1(archivePath, task.SHA1, task.Size); !ok {
					_ = os.RemoveAll(stagingDir)
					return vanillaInstallResult{}, fmt.Errorf("JNA: исходный JAR не соответствует метаданным: %s", task.Path)
				}
				rel, err := materializeLinuxJNA(archivePath, stagingDir, version, target.Arch)
				if err != nil {
					_ = os.RemoveAll(stagingDir)
					return vanillaInstallResult{}, fmt.Errorf("JNA %s (%s): %w", version, key, err)
				}
				sum, size, err := hashFile(filepath.Join(stagingDir, filepath.FromSlash(rel)))
				if err != nil {
					_ = os.RemoveAll(stagingDir)
					return vanillaInstallResult{}, err
				}
				file := vanillaDownloadedFile{Path: filepath.ToSlash(filepath.Join("natives", target.OS, target.Arch, rel)), Kind: "native", Size: size, SHA256: sum, TargetOS: []string{target.OS}}
				if _, exists := publishedNative[file.Path]; exists {
					_ = os.RemoveAll(stagingDir)
					return vanillaInstallResult{}, fmt.Errorf("Коллизия подписываемого модуля JNA: %s", file.Path)
				}
				publishedNative[file.Path] = file
				publishFiles = append(publishFiles, file)
			}
		}
		if failed {
			_ = os.RemoveAll(stagingDir)
			return vanillaInstallResult{}, fmt.Errorf("Ошибка: проверка хеша нативного тестового окружения %s", key)
		}
		if err := os.MkdirAll(filepath.Dir(finalDir), 0o755); err != nil {
			_ = os.RemoveAll(stagingDir)
			return vanillaInstallResult{}, err
		}
		if err := replaceDirectoryAtomicPortable(stagingDir, finalDir); err != nil {
			_ = os.RemoveAll(stagingDir)
			return vanillaInstallResult{}, fmt.Errorf("Публикация нативного компонента %s: %w", key, err)
		}
		downloadedFiles = append(downloadedFiles, publishFiles...)
	}

	virtualAssets := assets.Virtual || isLegacyVirtualAssetIndex(assetIndexID)
	if virtualAssets || assets.MapToResources {
		virtualIndexID := strings.TrimSpace(assetIndexID)
		if virtualAssets {
			if err := validateLegacyAssetIndexID(virtualIndexID); err != nil {
				return vanillaInstallResult{}, err
			}
		}

		type generatedAssetTree struct {
			enabled  bool
			finalRel string
			finalDir string
			staging  string
			kind     string
		}
		prepareTree := func(enabled bool, finalRel, kind string) (generatedAssetTree, error) {
			tree := generatedAssetTree{enabled: enabled, finalRel: filepath.ToSlash(finalRel), kind: kind}
			if !enabled {
				return tree, nil
			}
			finalDir, err := secureClientDestination(opts.ClientDir, tree.finalRel)
			if err != nil {
				return generatedAssetTree{}, err
			}
			parent := filepath.Dir(finalDir)
			if err := os.MkdirAll(parent, 0o755); err != nil {
				return generatedAssetTree{}, err
			}
			staging, err := os.MkdirTemp(parent, "."+filepath.Base(finalDir)+".staging-")
			if err != nil {
				return generatedAssetTree{}, err
			}
			tree.finalDir = finalDir
			tree.staging = staging
			return tree, nil
		}

		virtualTree, err := prepareTree(virtualAssets, filepath.Join("assets", "virtual", virtualIndexID), "virtual-asset")
		if err != nil {
			return vanillaInstallResult{}, fmt.Errorf("Подготовка виртуальных ресурсов %s: %w", virtualIndexID, err)
		}
		resourcesTree, err := prepareTree(assets.MapToResources, "resources", "resource-asset")
		if err != nil {
			if virtualTree.staging != "" {
				_ = os.RemoveAll(virtualTree.staging)
			}
			return vanillaInstallResult{}, fmt.Errorf("Подготовка ресурсов: %w", err)
		}
		defer func() {
			if virtualTree.staging != "" {
				_ = os.RemoveAll(virtualTree.staging)
			}
			if resourcesTree.staging != "" {
				_ = os.RemoveAll(resourcesTree.staging)
			}
		}()

		names := make([]string, 0, len(assets.Objects))
		for name := range assets.Objects {
			names = append(names, name)
		}
		sort.Strings(names)
		generatedFiles := make([]vanillaDownloadedFile, 0, len(names)*2)
		for _, name := range names {
			object := assets.Objects[name]
			source := filepath.Join(opts.ClientDir, "assets", "objects", object.Hash[:2], object.Hash)
			for _, tree := range []generatedAssetTree{virtualTree, resourcesTree} {
				if !tree.enabled {
					continue
				}
				dest, err := secureClientDestination(tree.staging, filepath.FromSlash(name))
				if err != nil {
					return vanillaInstallResult{}, err
				}
				if err := copyFileVerified(source, dest, object.Size, object.Hash); err != nil {
					return vanillaInstallResult{}, fmt.Errorf("%s %s: %w", tree.kind, name, err)
				}
				sum, size, err := hashFile(dest)
				if err != nil {
					return vanillaInstallResult{}, fmt.Errorf("Контрольная сумма %s %s: %w", tree.kind, name, err)
				}
				generatedFiles = append(generatedFiles, vanillaDownloadedFile{
					Path:   filepath.ToSlash(filepath.Join(tree.finalRel, filepath.FromSlash(name))),
					Kind:   tree.kind,
					Size:   size,
					SHA1:   object.Hash,
					SHA256: sum,
				})
			}
		}
		for _, tree := range []*generatedAssetTree{&virtualTree, &resourcesTree} {
			if !tree.enabled {
				continue
			}
			if err := replaceDirectoryAtomicPortable(tree.staging, tree.finalDir); err != nil {
				return vanillaInstallResult{}, fmt.Errorf("Публикация %s: %w", tree.kind, err)
			}
			tree.staging = ""
		}
		downloadedFiles = append(downloadedFiles, generatedFiles...)
	}

	sort.Slice(downloadedFiles, func(i, j int) bool { return downloadedFiles[i].Path < downloadedFiles[j].Path })
	result := vanillaInstallResult{
		SchemaVersion:     cliSchemaVersion,
		ToolVersion:       version,
		MinecraftVersion:  selectedID,
		ReleaseType:       selected.Type,
		ClientDir:         opts.ClientDir,
		JavaMajorVersion:  javaMajor,
		MainClass:         metadata.MainClass,
		AssetIndex:        assetIndexID,
		Targets:           opts.Targets,
		Files:             downloadedFiles,
		MetadataPath:      filepath.ToSlash(filepath.Join("versions", selectedID, selectedID+".json")),
		MetadataSource:    map[bool]string{true: "verified-cache", false: "upstream"}[resolved.Recovered],
		UpstreamRecovered: resolved.Recovered,
		Status:            "installed-and-verified",
	}
	for _, file := range downloadedFiles {
		result.TotalBytes += file.Size
		if file.Cached {
			result.Cached++
		} else {
			result.Downloaded++
		}
		if file.SharedCacheHit {
			result.SharedCacheHits++
		}
	}
	statePath, err := secureClientDestination(opts.ClientDir, ".launcher/vanilla-install.json")
	if err != nil {
		return vanillaInstallResult{}, err
	}
	if err := os.MkdirAll(filepath.Dir(statePath), 0o755); err != nil {
		return vanillaInstallResult{}, err
	}
	if err := writeJSONFile(statePath, result); err != nil {
		return vanillaInstallResult{}, err
	}
	return result, nil
}

func runVanillaDownloads(ctx context.Context, client *http.Client, root string, tasks []vanillaDownloadTask, workers int) ([]vanillaDownloadedFile, error) {
	if workers < 1 {
		workers = 1
	}
	if workers > 64 {
		workers = 64
	}
	jobs := make(chan vanillaDownloadTask)
	results := make(chan vanillaTaskResult, len(tasks))
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for task := range jobs {
				file, err := downloadPinnedArtifactRecoveringTransport(ctx, client, task, root)
				results <- vanillaTaskResult{File: file, Err: err}
				if err != nil {
					cancel()
				}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, task := range tasks {
			select {
			case <-ctx.Done():
				return
			case jobs <- task:
			}
		}
	}()
	go func() {
		wg.Wait()
		close(results)
	}()

	out := make([]vanillaDownloadedFile, 0, len(tasks))
	var firstErr error
	for result := range results {
		if result.Err != nil && firstErr == nil {
			firstErr = result.Err
		}
		if result.Err == nil {
			out = append(out, result.File)
		}
	}
	if firstErr != nil {
		return nil, firstErr
	}
	// Cancellation may stop the producer before any worker receives a task.
	// Never publish a partial materialization even without a factory recorder.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(out) != len(tasks) {
		return nil, fmt.Errorf("неполная загрузка артефактов: %d/%d", len(out), len(tasks))
	}
	if err := factoryRecorderFromContext0271(ctx).recordTasks(tasks, out); err != nil {
		return nil, err
	}
	return out, nil
}

// Only a pinned artifact may be retried after a body transfer is interrupted.
// A valid partial file can be resumed by the existing range/size/hash checks.
// Do not retry checksum errors, invalid paths, permanent HTTP failures or cancellation.
func downloadPinnedArtifactRecoveringTransport(ctx context.Context, client *http.Client, task vanillaDownloadTask, root string) (vanillaDownloadedFile, error) {
	const attempts = 3
	for attempt := 0; attempt < attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return vanillaDownloadedFile{}, err
		}
		file, err := downloadVanillaArtifact(ctx, client, task, root)
		if err == nil {
			return file, nil
		}
		if ctx.Err() != nil {
			return vanillaDownloadedFile{}, ctx.Err()
		}
		var networkError net.Error
		transient := errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.ErrUnexpectedEOF) ||
			errors.Is(err, io.EOF) || (errors.As(err, &networkError) && networkError.Timeout())
		if !validSHA1Hex(task.SHA1) || !transient || attempt == attempts-1 {
			return vanillaDownloadedFile{}, err
		}
		if err := sleepContext(ctx, compatibilityRetryDelay(nil, attempt)); err != nil {
			return vanillaDownloadedFile{}, err
		}
	}
	return vanillaDownloadedFile{}, errors.New("Недостижимое состояние восстановления артефакта")
}

func downloadVanillaArtifact(ctx context.Context, client *http.Client, task vanillaDownloadTask, root string) (vanillaDownloadedFile, error) {
	dest, err := secureClientDestination(root, task.Path)
	if err != nil {
		return vanillaDownloadedFile{}, err
	}
	if task.Size > maxCompatibilityArtifact {
		return vanillaDownloadedFile{}, fmt.Errorf("%s: размер артефакта %d превышает ограничение %d", task.Path, task.Size, maxCompatibilityArtifact)
	}
	if task.SHA1 != "" {
		if err := validateSHA1Hex(task.SHA1); err != nil {
			return vanillaDownloadedFile{}, fmt.Errorf("%s: %w", task.Path, err)
		}
		if ok, sha256sum, size := existingFileMatchesSHA1(dest, task.SHA1, task.Size); ok {
			if cache := sharedArtifactsFromContext0277(ctx); cache != nil && eligibleSharedArtifact0277(task.Kind) {
				if err := cache.store(ctx, dest, task.SHA1, sha256sum, size); err != nil {
					return vanillaDownloadedFile{}, err
				}
			}
			return vanillaDownloadedFile{Path: task.Path, Kind: task.Kind, Size: size, SHA1: strings.ToLower(task.SHA1), SHA256: sha256sum, TargetOS: uniqueStrings(task.TargetOS), Cached: true}, nil
		}
	}
	quarantined := false
	if _, statErr := os.Lstat(dest); statErr == nil {
		if task.SHA1 == "" {
			return vanillaDownloadedFile{}, fmt.Errorf("%s: существующий артефакт нельзя безопасно использовать повторно без SHA-1", task.Path)
		}
		quarantined, err = quarantineCompatibilityArtifact(root, task.Path, "Артефакт в кеше не прошёл проверку SHA-1 или размера Mojang")
		if err != nil {
			return vanillaDownloadedFile{}, err
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return vanillaDownloadedFile{}, statErr
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return vanillaDownloadedFile{}, err
	}
	if err := validateRemoteURL(task.URL); err != nil {
		return vanillaDownloadedFile{}, fmt.Errorf("%s: %w", task.Path, err)
	}
	// Общий CAS включается явно, индексируется контрольной суммой источника и повторно проверяется перед
	// копированием в конкретный клиент. Не создавайте жёсткие ссылки на записываемые файлы клиента.
	if cache := sharedArtifactsFromContext0277(ctx); cache != nil && task.SHA1 != "" && eligibleSharedArtifact0277(task.Kind) {
		hit, digest, size, cacheErr := cache.restore(ctx, dest, task.SHA1, task.Size)
		if cacheErr != nil {
			return vanillaDownloadedFile{}, fmt.Errorf("%s: общий кэш артефактов: %w", task.Path, cacheErr)
		}
		if hit {
			return vanillaDownloadedFile{Path: task.Path, Kind: task.Kind, Size: size, SHA1: strings.ToLower(task.SHA1), SHA256: digest, TargetOS: uniqueStrings(task.TargetOS), Cached: true, SharedCacheHit: true, Quarantined: quarantined}, nil
		}
	}

	tmp := dest + ".nlpart"
	resumeOffset, completedPartial, err := inspectVanillaPartial(tmp, task)
	if err != nil {
		return vanillaDownloadedFile{}, fmt.Errorf("%s: восстановление частичной загрузки: %w", task.Path, err)
	}
	if completedPartial {
		ok, sha256sum, size := existingFileMatchesSHA1(tmp, task.SHA1, task.Size)
		if !ok {
			if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
				return vanillaDownloadedFile{}, fmt.Errorf("%s: не удалось удалить повреждённый файл завершённой частичной загрузки: %w", task.Path, err)
			}
			resumeOffset = 0
		} else {
			if _, err := secureClientDestination(root, task.Path); err != nil {
				return vanillaDownloadedFile{}, err
			}
			if err := replaceFileAtomicPortable(tmp, dest); err != nil {
				return vanillaDownloadedFile{}, err
			}
			return vanillaDownloadedFile{Path: task.Path, Kind: task.Kind, Size: size, SHA1: strings.ToLower(task.SHA1), SHA256: sha256sum, TargetOS: uniqueStrings(task.TargetOS), Resumed: true, Quarantined: quarantined}, nil
		}
	}

	resp, resumed, err := fetchVanillaArtifactResponse(ctx, client, task, resumeOffset)
	if err != nil {
		return vanillaDownloadedFile{}, fmt.Errorf("%s: загрузка: %w", task.Path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return vanillaDownloadedFile{}, fmt.Errorf("%s: HTTP %d", task.Path, resp.StatusCode)
	}
	if resumed {
		if err := validateContentRange(resp.Header.Get("Content-Range"), resumeOffset, task.Size); err != nil {
			_ = os.Remove(tmp)
			return vanillaDownloadedFile{}, fmt.Errorf("%s: %w", task.Path, err)
		}
		if resp.ContentLength > 0 && task.Size > 0 && resp.ContentLength != task.Size-resumeOffset {
			_ = os.Remove(tmp)
			return vanillaDownloadedFile{}, fmt.Errorf("%s: после возобновления загрузки Content-Length=%d, ожидалось %d", task.Path, resp.ContentLength, task.Size-resumeOffset)
		}
	} else if task.Size > 0 && resp.ContentLength > 0 && resp.ContentLength != task.Size {
		return vanillaDownloadedFile{}, fmt.Errorf("%s: Content-Length=%d, ожидалось %d", task.Path, resp.ContentLength, task.Size)
	}

	h1 := sha1.New()
	h256 := sha256.New()
	var out *os.File
	if resumed {
		prefix, err := os.Open(tmp)
		if err != nil {
			return vanillaDownloadedFile{}, err
		}
		hashed, hashErr := io.Copy(io.MultiWriter(h1, h256), prefix)
		closeErr := prefix.Close()
		if hashErr != nil || closeErr != nil || hashed != resumeOffset {
			return vanillaDownloadedFile{}, fmt.Errorf("Ошибка: %s: частичный хеш префикса", task.Path)
		}
		out, err = os.OpenFile(tmp, os.O_WRONLY|os.O_APPEND, 0o644)
	} else {
		resumeOffset = 0
		out, err = os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	}
	if err != nil {
		return vanillaDownloadedFile{}, err
	}
	limit := maxCompatibilityArtifact - resumeOffset + 1
	written, copyErr := io.Copy(io.MultiWriter(out, h1, h256), io.LimitReader(resp.Body, limit))
	syncErr := out.Sync()
	closeErr := out.Close()
	totalWritten := resumeOffset + written
	// Сохраняйте исходную транспортную ошибку для точного правила повторной попытки на стороне
	// вызывающего кода. Форматирование через %v теряет классификацию errors.Is/As. Оставляйте
	// частично полученные байты для последующего восстановления с проверкой SHA-1.
	if copyErr != nil {
		return vanillaDownloadedFile{}, fmt.Errorf("%s: запись не завершена: %w (sync=%v close=%v)", task.Path, copyErr, syncErr, closeErr)
	}
	if syncErr != nil {
		return vanillaDownloadedFile{}, fmt.Errorf("%s: запись не завершена: %w (close=%v)", task.Path, syncErr, closeErr)
	}
	if closeErr != nil {
		return vanillaDownloadedFile{}, fmt.Errorf("%s: запись не завершена: %w", task.Path, closeErr)
	}
	gotSHA1 := hex.EncodeToString(h1.Sum(nil))
	gotSHA256 := hex.EncodeToString(h256.Sum(nil))
	if totalWritten > maxCompatibilityArtifact {
		_ = os.Remove(tmp)
		return vanillaDownloadedFile{}, fmt.Errorf("%s: размер артефакта превышает ограничение %d", task.Path, maxCompatibilityArtifact)
	}
	if task.Size > 0 && totalWritten != task.Size {
		// Корректно завершившаяся досрочно передача EOF также допускает возобновление;
		// сохраняйте частичные данные с проверенным ограничением размера, не теряя прогресс.
		return vanillaDownloadedFile{}, fmt.Errorf("%s: частичная загрузка %d/%d байт сохранена для восстановления: %w", task.Path, totalWritten, task.Size, io.ErrUnexpectedEOF)
	}
	if task.SHA1 != "" && !strings.EqualFold(gotSHA1, task.SHA1) {
		_ = os.Remove(tmp)
		return vanillaDownloadedFile{}, fmt.Errorf("Несоответствие: %s: SHA-1", task.Path)
	}
	if _, err := secureClientDestination(root, task.Path); err != nil {
		_ = os.Remove(tmp)
		return vanillaDownloadedFile{}, err
	}
	if err := replaceFileAtomicPortable(tmp, dest); err != nil {
		return vanillaDownloadedFile{}, err
	}
	if cache := sharedArtifactsFromContext0277(ctx); cache != nil && task.SHA1 != "" && eligibleSharedArtifact0277(task.Kind) {
		if err := cache.store(ctx, dest, task.SHA1, gotSHA256, totalWritten); err != nil {
			return vanillaDownloadedFile{}, fmt.Errorf("%s: сохранение в общий кэш: %w", task.Path, err)
		}
	}
	return vanillaDownloadedFile{Path: task.Path, Kind: task.Kind, Size: totalWritten, SHA1: gotSHA1, SHA256: gotSHA256, TargetOS: uniqueStrings(task.TargetOS), Cached: false, Resumed: resumed, Quarantined: quarantined}, nil
}

func inspectVanillaPartial(tmp string, task vanillaDownloadTask) (offset int64, completed bool, err error) {
	info, err := os.Lstat(tmp)
	if errors.Is(err, os.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return 0, false, errors.New(".nlpart должен быть обычным файлом")
	}
	if task.Size <= 0 || task.SHA1 == "" || info.Size() <= 0 || info.Size() > task.Size {
		if err := os.Remove(tmp); err != nil {
			return 0, false, err
		}
		return 0, false, nil
	}
	if info.Size() == task.Size {
		return info.Size(), true, nil
	}
	return info.Size(), false, nil
}

// forgeLibraryRecoveryURLs permits recovery only for an exact, pinned Maven
// library from a known official repository. Never substitute coordinates, a
// classifier, a version, or a hash; do not route arbitrary/custom URLs.
func forgeLibraryRecoveryURLs(task vanillaDownloadTask) []string {
	if (task.Kind != "forge-library" && task.Kind != "neoforge-library") || !validSHA1Hex(task.SHA1) || !strings.HasPrefix(task.Path, "libraries/") {
		return nil
	}
	rel := strings.TrimPrefix(task.Path, "libraries/")
	if validateVanillaRelativePath(rel) != nil {
		return nil
	}
	bases := []string{defaultForgeMavenBase, defaultNeoForgeMavenBase, defaultMavenCentralBase, defaultMojangLibraryBase}
	primary := ""
	for _, base := range bases {
		if task.URL == base+"/"+rel {
			primary = base
			break
		}
	}
	if primary == "" {
		return nil
	}
	// The same repository may have a cached negative response. Retry the
	// exact path with cache bypass before trying a publisher's other Maven
	// repository. Every returned byte remains subject to the ORIGINAL pin.
	urls := []string{task.URL, task.URL}
	for _, base := range bases {
		if base != primary {
			urls = append(urls, base+"/"+rel)
		}
	}
	return urls
}

func fetchPinnedArtifactResponse(ctx context.Context, client *http.Client, task vanillaDownloadTask, headers http.Header) (*http.Response, error) {
	agent := "Launcher/" + version + " VanillaMaterializer"
	resp, err := compatibilityGETWithHeaders(ctx, client, task.URL, agent, headers)
	if err != nil || resp.StatusCode != http.StatusNotFound {
		return resp, err
	}
	urls := forgeLibraryRecoveryURLs(task)
	if len(urls) == 0 {
		return resp, nil
	}
	retryHeaders := headers.Clone()
	if retryHeaders == nil {
		retryHeaders = make(http.Header)
	}
	retryHeaders.Set("Cache-Control", "no-cache, no-store")
	retryHeaders.Set("Pragma", "no-cache")
	for i, candidate := range urls {
		if err := ctx.Err(); err != nil {
			resp.Body.Close()
			return nil, err
		}
		resp.Body.Close()
		if i < 2 {
			if err := sleepContext(ctx, compatibilityRetryDelay(nil, i)); err != nil {
				return nil, err
			}
		}
		resp, err = compatibilityGETWithHeaders(ctx, client, candidate, agent, retryHeaders)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusNotFound {
			if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusPartialContent {
				fmt.Fprintf(os.Stderr, "[maven-recovery] %s: %s (исходный SHA-1 сохраняется)\n", task.Path, candidate)
			}
			return resp, nil
		}
	}
	return resp, nil
}

func fetchVanillaArtifactResponse(ctx context.Context, client *http.Client, task vanillaDownloadTask, resumeOffset int64) (*http.Response, bool, error) {
	var headers http.Header
	if resumeOffset > 0 && task.Size > resumeOffset {
		headers = make(http.Header)
		headers.Set("Range", fmt.Sprintf("bytes=%d-", resumeOffset))
	}
	resp, err := fetchPinnedArtifactResponse(ctx, client, task, headers)
	if err != nil {
		return nil, false, err
	}
	// A mirror can ignore Range. The caller verifies the range/size and the
	// complete artifact hash before the atomic publish, even after recovery.
	return resp, headers != nil && resp.StatusCode == http.StatusPartialContent, nil
}

func validateContentRange(value string, expectedStart, expectedTotal int64) error {
	value = strings.TrimSpace(value)
	var start, end, total int64
	if _, err := fmt.Sscanf(value, "bytes %d-%d/%d", &start, &end, &total); err != nil {
		return fmt.Errorf("некорректный Content-Range %q", value)
	}
	if start != expectedStart || end < start || (expectedTotal > 0 && total != expectedTotal) || (expectedTotal > 0 && end >= expectedTotal) {
		return fmt.Errorf("Несовпадение заголовка Content-Range: %q", value)
	}
	return nil
}

func existingFileMatchesSHA1(path, expected string, expectedSize int64) (bool, string, int64) {
	f, err := os.Open(path)
	if err != nil {
		return false, "", 0
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.IsDir() || (expectedSize > 0 && info.Size() != expectedSize) {
		return false, "", 0
	}
	h1 := sha1.New()
	h256 := sha256.New()
	if _, err := io.Copy(io.MultiWriter(h1, h256), f); err != nil {
		return false, "", 0
	}
	if !strings.EqualFold(hex.EncodeToString(h1.Sum(nil)), expected) {
		return false, "", 0
	}
	return true, hex.EncodeToString(h256.Sum(nil)), info.Size()
}

func extractNativeJar(archivePath, targetDir string, excludes []string) ([]string, error) {
	reader, err := zip.OpenReader(archivePath)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	if len(reader.File) > maxCompatibilityNativeEntries {
		return nil, fmt.Errorf("в нативном архиве слишком много элементов: %d", len(reader.File))
	}
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return nil, err
	}
	extracted := []string{}
	var totalExtracted int64
	for _, entry := range reader.File {
		name := strings.ReplaceAll(entry.Name, "\\", "/")
		if name == "" || strings.HasSuffix(name, "/") {
			continue
		}
		if strings.HasPrefix(strings.ToUpper(name), "META-INF/") || isExcludedNative(name, excludes) {
			continue
		}
		clean := path.Clean(name)
		if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") || clean != name {
			return nil, fmt.Errorf("Запись архива выходит за разрешённый путь: %s", entry.Name)
		}
		mode := entry.Mode()
		if mode&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("Архив нативных библиотек содержит символическую ссылку: %s", entry.Name)
		}
		if !mode.IsRegular() {
			return nil, fmt.Errorf("Архив нативных библиотек содержит запись неподдерживаемого типа: %s", entry.Name)
		}
		if entry.UncompressedSize64 > uint64(maxCompatibilityNativeEntry) {
			return nil, fmt.Errorf("Запись %s в архиве нативных библиотек имеет небезопасный размер %d", entry.Name, entry.UncompressedSize64)
		}
		if totalExtracted > maxCompatibilityNativeExtract-int64(entry.UncompressedSize64) {
			return nil, fmt.Errorf("Размер распакованных нативных библиотек превышает %d байт", maxCompatibilityNativeExtract)
		}
		dst, err := secureClientDestination(targetDir, clean)
		if err != nil {
			return nil, err
		}
		rel, err := filepath.Rel(targetDir, dst)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
			return nil, fmt.Errorf("Путь нативного компонента выходит за пределы архива: %s", entry.Name)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return nil, err
		}
		src, err := entry.Open()
		if err != nil {
			return nil, err
		}
		tmp := dst + ".nlpart"
		if info, err := os.Lstat(tmp); err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
			src.Close()
			return nil, fmt.Errorf("Временный путь нативного компонента имеет небезопасный тип: %s", tmp)
		}
		out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
		if err != nil {
			src.Close()
			return nil, err
		}
		copied, copyErr := io.Copy(out, io.LimitReader(src, maxCompatibilityNativeEntry+1))
		syncErr := out.Sync()
		closeErr := out.Close()
		src.Close()
		if copyErr != nil || syncErr != nil || closeErr != nil {
			_ = os.Remove(tmp)
			return nil, fmt.Errorf("Ошибка: распаковка нативного пакета %s", entry.Name)
		}
		if copied != int64(entry.UncompressedSize64) || copied > maxCompatibilityNativeEntry {
			_ = os.Remove(tmp)
			return nil, fmt.Errorf("Нативный компонент %s: размер после распаковки не совпадает (получено %d, ожидалось %d)", entry.Name, copied, entry.UncompressedSize64)
		}
		if info, err := os.Lstat(dst); err == nil {
			if !info.Mode().IsRegular() {
				_ = os.Remove(tmp)
				return nil, fmt.Errorf("Конфликт путей нативных компонентов: %s", name)
			}
			oldHash, oldSize, e1 := hashFile(dst)
			newHash, newSize, e2 := hashFile(tmp)
			if e1 != nil || e2 != nil || oldHash != newHash || oldSize != newSize {
				_ = os.Remove(tmp)
				return nil, fmt.Errorf("Конфликт содержимого нативных компонентов: %s", name)
			}
			_ = os.Remove(tmp)
		} else if errors.Is(err, os.ErrNotExist) {
			if err := replaceFileAtomicPortable(tmp, dst); err != nil {
				_ = os.Remove(tmp)
				return nil, err
			}
		} else {
			_ = os.Remove(tmp)
			return nil, err
		}
		totalExtracted += copied
		extracted = append(extracted, filepath.ToSlash(clean))
	}
	sort.Strings(extracted)
	return extracted, nil
}

func copyFileVerified(src, dst string, expectedSize int64, expectedSHA1 string) error {
	ok, _, _ := existingFileMatchesSHA1(src, expectedSHA1, expectedSize)
	if !ok {
		return errors.New("Исходный игровой ресурс не прошёл проверку SHA-1 и размера")
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".nlpart"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	// Хешируйте фактически скопированные байты: источник мог измениться после начальной проверки
	// кэша либо во время копирования. Никогда не публикуйте ресурс/виртуальный ресурс, если его
	// итоговые байты больше не совпадают с хешем Mojang.
	copiedHash := sha1.New()
	copied, copyErr := io.Copy(io.MultiWriter(out, copiedHash), in)
	if copyErr != nil || copied != expectedSize || !strings.EqualFold(hex.EncodeToString(copiedHash.Sum(nil)), expectedSHA1) {
		out.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("Исходный ресурс изменился при копировании: размер=%d, ожидалось=%d, ошибка=%v", copied, expectedSize, copyErr)
	}
	if err := out.Sync(); err != nil {
		out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := replaceFileAtomicPortable(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func fetchJSONBytes(ctx context.Context, client *http.Client, source string, max int64) ([]byte, error) {
	return fetchBytesVerified(ctx, client, source, "", 0, max, false)
}

func fetchBytesVerified(ctx context.Context, client *http.Client, source, expectedSHA1 string, expectedSize, max int64, requireHash bool) ([]byte, error) {
	if requireHash && expectedSHA1 == "" {
		return nil, errors.New("Обязательна контрольная сумма исходного поставщика")
	}
	if err := validateRemoteURL(source); err != nil {
		return nil, err
	}
	resp, err := compatibilityGET(ctx, client, source, "Launcher/"+version+" VanillaMaterializer")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if expectedSize > 0 && resp.ContentLength > 0 && resp.ContentLength != expectedSize {
		return nil, fmt.Errorf("Content-Length=%d, ожидалось %d", resp.ContentLength, expectedSize)
	}
	if max <= 0 {
		max = 64 << 20
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("Размер ответа превышает лимит %d байт", max)
	}
	if expectedSize > 0 && int64(len(data)) != expectedSize {
		return nil, fmt.Errorf("размер %d, ожидался %d", len(data), expectedSize)
	}
	if expectedSHA1 != "" {
		sum := sha1.Sum(data)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), expectedSHA1) {
			return nil, errors.New("Несоответствие: SHA-1")
		}
	}
	return data, nil
}

func secureHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 2 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 6 {
				return errors.New("слишком много перенаправлений HTTP")
			}
			return validateRemoteURL(req.URL.String())
		},
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          64,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   15 * time.Second,
			ExpectContinueTimeout: time.Second,
		},
	}
}

func validateRemoteURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" || parsed.Opaque != "" {
		return fmt.Errorf("некорректный URL удалённого ресурса: %q", raw)
	}
	if parsed.User != nil || parsed.Fragment != "" || strings.ContainsAny(raw, "\r\n\x00") {
		return fmt.Errorf("URL удалённого ресурса содержит учётные данные, фрагмент или управляющие символы: %q", raw)
	}
	host := strings.ToLower(strings.TrimSpace(parsed.Hostname()))
	if strings.Contains(host, "%") {
		return fmt.Errorf("URL удалённого ресурса содержит идентификатор зоны IPv6: %q", raw)
	}
	if parsed.Scheme == "https" {
		if ip := net.ParseIP(host); ip != nil && isPrivateCompatibilityIP(ip) && !allowPrivateCompatibilityUpstream() {
			return fmt.Errorf("Для приватного или локального HTTPS-источника требуется LAUNCHER_ALLOW_PRIVATE_UPSTREAM=1: %s", raw)
		}
		return nil
	}
	if parsed.Scheme == "http" {
		if host == "localhost" || host == "127.0.0.1" || host == "::1" {
			return nil
		}
	}
	return fmt.Errorf("URL удалённого ресурса должен использовать HTTPS: %s", raw)
}

func allowPrivateCompatibilityUpstream() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("LAUNCHER_ALLOW_PRIVATE_UPSTREAM"))) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func isPrivateCompatibilityIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

func resolveRequestedMinecraftVersion(manifest MojangVersionManifest, requested string) string {
	normalized := strings.TrimSpace(requested)
	switch strings.ToLower(normalized) {
	case "", "latest", "latest-release", "release":
		return manifest.Latest["release"]
	case "latest-snapshot", "snapshot":
		return manifest.Latest["snapshot"]
	case "1.0.0":
		// Канонический идентификатор первого выпуска Mojang — "1.0". Принимайте
		// обычную запись семантической версии, не выдумывая несуществующую версию.
		return "1.0"
	default:
		return normalized
	}
}

func isLegacyVirtualAssetIndex(id string) bool {
	switch strings.ToLower(strings.TrimSpace(id)) {
	case "pre-1.6", "legacy":
		return true
	default:
		return false
	}
}

func validateLegacyAssetIndexID(id string) error {
	id = strings.TrimSpace(id)
	if id == "" || strings.ContainsAny(id, `/\`) || id == "." || id == ".." || strings.ContainsRune(id, '\x00') {
		return fmt.Errorf("Небезопасный идентификатор устаревшего индекса ресурсов: %q", id)
	}
	return nil
}

func parseVanillaTargets(raw string) ([]vanillaTarget, error) {
	if strings.TrimSpace(raw) == "" {
		return []vanillaTarget{currentVanillaTarget()}, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]vanillaTarget, 0, len(parts))
	seen := map[string]bool{}
	for _, part := range parts {
		fields := strings.Split(strings.TrimSpace(part), "/")
		if len(fields) != 2 {
			return nil, fmt.Errorf("Некорректное значение --target %q: ожидается формат os/arch", part)
		}
		target, err := normalizeVanillaTarget(vanillaTarget{OS: fields[0], Arch: fields[1]})
		if err != nil {
			return nil, err
		}
		key := target.OS + "/" + target.Arch
		if !seen[key] {
			seen[key] = true
			out = append(out, target)
		}
	}
	return out, nil
}

func currentVanillaTarget() vanillaTarget {
	osName := runtime.GOOS
	if osName == "darwin" {
		osName = "osx"
	}
	return vanillaTarget{OS: osName, Arch: normalizeVanillaArch(runtime.GOARCH)}
}

func normalizeVanillaTarget(target vanillaTarget) (vanillaTarget, error) {
	osName := strings.ToLower(strings.TrimSpace(target.OS))
	switch osName {
	case "win", "windows":
		osName = "windows"
	case "linux":
	case "darwin", "mac", "macos", "osx":
		osName = "osx"
	default:
		return vanillaTarget{}, fmt.Errorf("Неподдерживаемая целевая ОС: %s", target.OS)
	}
	arch := normalizeVanillaArch(target.Arch)
	switch arch {
	case "x86", "x86_64", "aarch64", "arm":
	default:
		return vanillaTarget{}, fmt.Errorf("Неподдерживаемая целевая архитектура: %s", target.Arch)
	}
	return vanillaTarget{OS: osName, Arch: arch}, nil
}

func normalizeVanillaArch(arch string) string {
	switch strings.ToLower(strings.TrimSpace(arch)) {
	case "amd64", "x64", "x86_64":
		return "x86_64"
	case "386", "i386", "i686", "x86":
		return "x86"
	case "arm64", "aarch64":
		return "aarch64"
	case "arm", "arm32":
		return "arm"
	default:
		return strings.ToLower(strings.TrimSpace(arch))
	}
}

func nativeArchForTarget(arch string) string {
	if arch == "x86" || arch == "arm" {
		return "32"
	}
	return "64"
}

func hasMojangDownloadDescriptor(download MojangDownload) bool {
	return strings.TrimSpace(download.Path) != "" || strings.TrimSpace(download.URL) != "" || strings.TrimSpace(download.SHA1) != "" || download.Size > 0 || strings.TrimSpace(download.ID) != ""
}

func nativeClassifierForTarget(natives map[string]string, osName string) string {
	if natives == nil {
		return ""
	}
	if value := natives[osName]; value != "" {
		return value
	}
	if osName == "osx" {
		return natives["macos"]
	}
	return ""
}

// flattenLWJGLWindowsNatives копирует только точную структуру нативного
// classifier в java.library.path. Исходный JAR проверен по SHA-1 метаданных
// Mojang, а оригинал и алиас включаются в манифест SHA-256 пакета. Любые коллизии
// или символьные ссылки приводят к отказу.
func flattenLWJGLWindowsNatives(root string, extracted []string, arch string) ([]string, error) {
	classifierArch := ""
	switch arch {
	case "x86_64":
		classifierArch = "x64"
	case "aarch64":
		classifierArch = "arm64"
	default:
		return nil, fmt.Errorf("Не поддерживается: архитектура LWJGL для Windows: %s", arch)
	}
	prefix := "windows/" + classifierArch + "/org/lwjgl/"
	aliases := make([]string, 0)
	for _, rel := range extracted {
		clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(rel)))
		if !strings.HasPrefix(clean, prefix) || !strings.HasSuffix(strings.ToLower(clean), ".dll") {
			continue
		}
		base := path.Base(clean)
		if base == "." || base == ".." || strings.ContainsAny(base, "\\/") {
			return nil, fmt.Errorf("Некорректное значение: имя нативной библиотеки LWJGL для Windows: %q", base)
		}
		from, err := secureClientDestination(root, clean)
		if err != nil {
			return nil, err
		}
		to, err := secureClientDestination(root, base)
		if err != nil {
			return nil, err
		}
		if _, err := os.Lstat(to); err == nil {
			return nil, fmt.Errorf("Конфликт имён нативных файлов LWJGL Windows: %s", base)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		data, err := os.ReadFile(from)
		if err != nil {
			return nil, err
		}
		if len(data) == 0 || int64(len(data)) > maxCompatibilityNativeEntry {
			return nil, fmt.Errorf("Некорректное значение: размер нативной библиотеки LWJGL для Windows: %s", base)
		}
		if err := writeAtomicBytes(to, data, 0o644); err != nil {
			return nil, err
		}
		aliases = append(aliases, base)
	}
	return aliases, nil
}

// flattenLWJGLMacOSNatives предоставляет точные нативные файлы платформы в корне
// java.library.path. Она не заменяет файлы x64 на Apple Silicon. При коллизии функция
// отказывает вместо незаметной подмены библиотеки JVM.
func flattenLWJGLMacOSNatives(root string, extracted []string, arch string) ([]string, error) {
	archToken := ""
	switch arch {
	case "x86_64":
		archToken = "x64"
	case "aarch64":
		archToken = "arm64"
	default:
		return nil, fmt.Errorf("Не поддерживается: LWJGL архитектура macOS: %s", arch)
	}
	prefixes := []string{"macos/" + archToken + "/org/lwjgl/", "osx/" + archToken + "/org/lwjgl/"}
	aliases := make([]string, 0)
	for _, rel := range extracted {
		clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(rel)))
		match := false
		for _, prefix := range prefixes {
			if strings.HasPrefix(clean, prefix) {
				match = true
				break
			}
		}
		if !match || !strings.HasSuffix(strings.ToLower(clean), ".dylib") {
			continue
		}
		base := path.Base(clean)
		if base == "." || base == ".." || strings.ContainsAny(base, "\\/") {
			return nil, fmt.Errorf("Некорректное значение: имя нативной библиотеки LWJGL для macOS: %q", base)
		}
		from, err := secureClientDestination(root, clean)
		if err != nil {
			return nil, err
		}
		to, err := secureClientDestination(root, base)
		if err != nil {
			return nil, err
		}
		data, err := os.ReadFile(from)
		if err != nil {
			return nil, err
		}
		if len(data) == 0 || int64(len(data)) > maxCompatibilityNativeEntry {
			return nil, fmt.Errorf("Некорректное значение: размер нативной библиотеки LWJGL для macOS: %s", base)
		}
		if existing, err := os.Lstat(to); err == nil {
			if !existing.Mode().IsRegular() || existing.Size() != int64(len(data)) {
				return nil, fmt.Errorf("Конфликт имён нативных файлов LWJGL macOS: %s", base)
			}
			sum, _, err := hashFile(to)
			want := sha256.Sum256(data)
			if err != nil || sum != hex.EncodeToString(want[:]) {
				return nil, fmt.Errorf("Конфликт содержимого нативных файлов LWJGL macOS: %s", base)
			}
			// Несколько подписанных архивов могут включать одинаковые байты. Повторно используйте
			// извлечённый алиас вместо отклонения корректной установки.
			aliases = append(aliases, base)
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if err := writeAtomicBytes(to, data, 0o644); err != nil {
			return nil, err
		}
		aliases = append(aliases, base)
	}
	return aliases, nil
}

// lwjglLinuxARM64Fallback описывает только нативные модули LWJGL с опубликованными
// ARM64-классификаторами. Это не универсальный резервный режим для отсутствующих библиотек
// Mojang: неверные или отсутствующие контрольные суммы издателя приводят к отказу установки.
func isLWJGLARM64NativeArchive(name string) bool {
	return strings.HasPrefix(name, "libraries/org/lwjgl/") &&
		(strings.HasSuffix(name, "-natives-linux-arm64.jar") || strings.HasSuffix(name, "-natives-linux-aarch64.jar"))
}

func flattenLWJGLARM64Natives(root string, extracted []string) ([]string, error) {
	aliases := []string{}
	for _, rel := range extracted {
		clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(rel)))
		if !(strings.HasPrefix(clean, "linux/arm64/org/lwjgl/") || strings.HasPrefix(clean, "linux/aarch64/org/lwjgl/")) || !strings.HasSuffix(clean, ".so") {
			continue
		}
		base := path.Base(clean)
		if strings.ContainsAny(base, "\\/") || base == "." || base == ".." {
			return nil, fmt.Errorf("Некорректное значение: имя нативной библиотеки LWJGL: %s", base)
		}
		from, err := secureClientDestination(root, clean)
		if err != nil {
			return nil, err
		}
		to, err := secureClientDestination(root, base)
		if err != nil {
			return nil, err
		}
		if _, err := os.Lstat(to); err == nil {
			return nil, fmt.Errorf("Конфликт имён нативных файлов LWJGL: %s", base)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		data, err := os.ReadFile(from)
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > maxCompatibilityNativeEntry {
			return nil, fmt.Errorf("Превышен допустимый размер: псевдоним нативной библиотеки LWJGL: %s", base)
		}
		if err := writeAtomicBytes(to, data, 0o644); err != nil {
			return nil, err
		}
		aliases = append(aliases, base)
	}
	return aliases, nil
}

func lwjglLinuxARM64Fallback(name string, target vanillaTarget) (string, bool) {
	if target.OS != "linux" || target.Arch != "aarch64" {
		return "", false
	}
	parts := strings.Split(name, ":")
	// NeoForge 26.x может поставлять ядро LWJGL как org.lwjgl:lwjgl:<version>:unsafe.
	// Java-артефакту всё равно нужен базовый нативный архив без
	// классификатора, иначе на Linux ARM64 ранний вывод окна падает до
	// запуска главного класса Minecraft. Не распространяйте это правило
	// на другие классификаторы или группы Maven.
	if len(parts) == 4 && parts[0] == "org.lwjgl" && parts[1] == "lwjgl" && parts[3] == "unsafe" {
		parts = parts[:3]
	}
	if len(parts) != 3 || parts[0] != "org.lwjgl" {
		return "", false
	}
	switch parts[1] {
	case "lwjgl", "lwjgl-freetype", "lwjgl-glfw", "lwjgl-jemalloc", "lwjgl-openal", "lwjgl-opengl", "lwjgl-sdl", "lwjgl-shaderc", "lwjgl-spvc", "lwjgl-stb", "lwjgl-tinyfd", "lwjgl-vma":
	default:
		return "", false // Например, lwjgl-vulkan не публикует обычный нативный JAR.
	}
	if !regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)+(?:[-.][A-Za-z0-9]+)*$`).MatchString(parts[2]) {
		return "", false
	}
	module, ver := parts[1], parts[2]
	return "org/lwjgl/" + module + "/" + ver + "/" + module + "-" + ver + "-natives-linux-arm64.jar", true
}

// Resolve Mojang-specific versions against the official Mojang library origin.
// Keep the exact coordinate and classifier; the caller must still verify the
// published checksum and fail closed if the exact native is unavailable.
func lwjglLinuxARM64NativeURL(name, nativeRel string) string {
	parts := strings.Split(name, ":")
	if len(parts) >= 3 && strings.Contains(parts[2], "-mojang-") {
		return defaultMojangLibraryBase + "/" + nativeRel
	}
	return defaultLWJGLMavenBase + "/" + nativeRel
}

// The upstream can publish either of the two equivalent ARM64 classifiers.
// A missing checksum for one spelling is not proof that the other is missing.
// Never change the Maven module/version, repository, or architecture. An invalid
// checksum or other HTTP failure is not an invitation to select another artifact.
func resolveLWJGLARM64Native(ctx context.Context, client *http.Client, name, nativeRel string) (string, string, string, error) {
	if !strings.HasSuffix(nativeRel, "-natives-linux-arm64.jar") {
		return "", "", "", errors.New("Invalid Linux ARM64 native path")
	}
	paths := []string{nativeRel, strings.TrimSuffix(nativeRel, "-natives-linux-arm64.jar") + "-natives-linux-aarch64.jar"}
	for _, rel := range paths {
		upstream := lwjglLinuxARM64NativeURL(name, rel)
		shaData, err := fetchLimitedBytes(ctx, client, upstream+".sha1", 256)
		if err != nil {
			if err.Error() == "HTTP 404" {
				continue
			}
			return "", "", "", err
		}
		sha := parseSHA1Sidecar(string(shaData))
		if sha == "" {
			return "", "", "", errors.New("Неверная опубликованная контрольная сумма LWJGL Linux ARM64")
		}
		return rel, upstream, sha, nil
	}
	return "", "", "", errors.New("Нет опубликованной контрольной суммы для точного Linux ARM64 артефакта")
}

// Если Mojang предоставляет классификаторы, всегда предпочитайте именно их.
func mojangHasARM64Native(lib MojangLibrary, all []MojangLibrary) bool {
	for name := range lib.Downloads.Classifiers {
		if name == "natives-linux-arm64" || name == "natives-linux-aarch64" {
			return true
		}
	}
	base := lib.Name
	// The unsafe Java binding uses the same native classifier as the base module.
	if strings.HasPrefix(base, "org.lwjgl:lwjgl:") && strings.HasSuffix(base, ":unsafe") {
		base = strings.TrimSuffix(base, ":unsafe")
	}
	for _, entry := range all {
		if (entry.Name == base+":natives-linux-arm64" || entry.Name == base+":natives-linux-aarch64") && rulesAllowTarget(entry.Rules, vanillaTarget{OS: "linux", Arch: "aarch64"}) {
			return true
		}
	}
	return false
}

func isClassifiedNativeLibrary(name string) bool {
	parts := strings.Split(strings.TrimSpace(name), ":")
	return len(parts) >= 4 && strings.HasPrefix(strings.ToLower(parts[3]), "natives-")
}

func rulesAllowTarget(rules []map[string]any, target vanillaTarget) bool {
	if len(rules) == 0 {
		return true
	}
	allowed := false
	for _, rule := range rules {
		action, _ := rule["action"].(string)
		matches := true
		if osRule, ok := rule["os"].(map[string]any); ok {
			if name, ok := osRule["name"].(string); ok && strings.TrimSpace(name) != "" {
				matches = matches && vanillaOSRuleMatches(name, target)
			}
			if arch, ok := osRule["arch"].(string); ok && strings.TrimSpace(arch) != "" {
				re, err := regexp.Compile("^(?:" + arch + ")$")
				if err != nil {
					matches = false
				} else {
					matches = matches && (re.MatchString(target.Arch) || re.MatchString(vanillaArchAlias(target.Arch)))
				}
			}
		}
		// При материализации на этапе сборки нет динамического состояния возможностей лаунчера; записи с условиями возможностей
		// сохраняются лишь тогда, когда для них не требуется истинное значение возможности. Во время запуска среда проверяет их повторно.
		if features, ok := rule["features"].(map[string]any); ok {
			for _, expected := range features {
				if value, ok := expected.(bool); ok && value {
					matches = false
				}
			}
		}
		if matches {
			if action == "allow" {
				allowed = true
			} else if action == "disallow" {
				allowed = false
			}
		}
	}
	return allowed
}

func vanillaArchAlias(arch string) string {
	switch normalizeVanillaArch(arch) {
	case "x86_64":
		return "x64"
	case "aarch64":
		return "arm64"
	default:
		return normalizeVanillaArch(arch)
	}
}

func vanillaOSRuleMatches(name string, target vanillaTarget) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	aliases := map[string]string{"win": "windows", "darwin": "osx", "mac": "osx", "macos": "osx"}
	if v, ok := aliases[n]; ok {
		n = v
	}
	for _, suffix := range []struct{ token, arch string }{{"-arm64", "aarch64"}, {"-aarch64", "aarch64"}, {"-x64", "x86_64"}, {"-x86_64", "x86_64"}} {
		if strings.HasSuffix(n, suffix.token) {
			base := strings.TrimSuffix(n, suffix.token)
			if base == "macos" || base == "mac" || base == "darwin" {
				base = "osx"
			}
			return base == target.OS && suffix.arch == target.Arch
		}
	}
	return n == target.OS
}

func libraryArtifactAppliesToTarget(name string, target vanillaTarget) bool {
	parts := strings.Split(strings.TrimSpace(name), ":")
	if len(parts) < 4 || !strings.HasPrefix(strings.ToLower(parts[3]), "natives-") {
		return true
	}
	classifier := strings.ToLower(parts[3])
	aliases := []string{target.OS}
	if target.OS == "osx" {
		aliases = []string{"macos", "osx"}
	}
	for _, osName := range aliases {
		prefix := "natives-" + osName
		if classifier == prefix {
			// Нативные файлы прежнего формата без classifier содержат бинарные файлы и для 32, и для 64 бит.
			return target.Arch == "x86" || target.Arch == "x86_64"
		}
		if !strings.HasPrefix(classifier, prefix+"-") {
			continue
		}
		suffix := strings.TrimPrefix(classifier, prefix+"-")
		switch suffix {
		case "x64", "x86_64", "amd64":
			return target.Arch == "x86_64"
		case "arm64", "aarch64":
			return target.Arch == "aarch64"
		case "x86", "i386", "i686":
			return target.Arch == "x86"
		case "arm32", "arm":
			return target.Arch == "arm"
		default:
			return false // никогда не устанавливать для неизвестной аппаратной архитектуры
		}
	}
	return false
}

func extractExcludes(extract map[string]any) []string {
	raw, ok := extract["exclude"].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if value, ok := item.(string); ok && strings.TrimSpace(value) != "" {
			out = append(out, strings.ReplaceAll(value, "\\", "/"))
		}
	}
	return out
}

func isExcludedNative(name string, excludes []string) bool {
	for _, prefix := range excludes {
		prefix = strings.TrimPrefix(strings.ReplaceAll(prefix, "\\", "/"), "/")
		if prefix != "" && strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func validateVanillaLaunchMetadata(v vanillaVersionMetadata) error {
	if len(v.Arguments.Game) == 0 && strings.TrimSpace(v.MinecraftArgs) == "" {
		return fmt.Errorf("Minecraft %s version.json не содержит исполняемые arguments.game или minecraftArguments", strings.TrimSpace(v.ID))
	}
	return nil
}

func isLegacyVanilla0170v1Release(version string) bool {
	_, ok := legacyVanilla0170v1ReleaseSet[strings.TrimSpace(version)]
	return ok
}

func javaMajorFromVersion(minecraftVersion string, v MojangVersionFile) (int, error) {
	metadataMajor := 0
	if raw, ok := v.JavaVersion["majorVersion"]; ok {
		switch n := raw.(type) {
		case float64:
			if n > 0 && n == float64(int(n)) {
				metadataMajor = int(n)
			}
		case int:
			if n > 0 {
				metadataMajor = n
			}
		case json.Number:
			value, err := strconv.Atoi(n.String())
			if err == nil && value > 0 {
				metadataMajor = value
			}
		}
	}
	if isLegacyVanillaJava8Release(minecraftVersion) {
		if metadataMajor != 0 && metadataMajor != 8 {
			return 0, fmt.Errorf("Minecraft %s: несовпадение требований Java в метаданных Mojang: для старой версии Vanilla требуется Java 8, указана Java %d", minecraftVersion, metadataMajor)
		}
		return 8, nil
	}
	if expected, enforced := expectedJavaMajorForVanilla0170v2(minecraftVersion); enforced {
		if metadataMajor == 0 {
			return 0, fmt.Errorf("Minecraft %s: метаданные Mojang не содержат javaVersion.majorVersion; 0.17.0v2 требует точной версии Java %d", minecraftVersion, expected)
		}
		if metadataMajor != expected {
			return 0, fmt.Errorf("Несовпадение версии Java в метаданных Mojang для Minecraft %s (0.17.0v2): ожидалась Java %d, указана Java %d", minecraftVersion, expected, metadataMajor)
		}
		return metadataMajor, nil
	}
	if expected, enforced := expectedJavaMajorForVanilla0170v3(minecraftVersion); enforced {
		if metadataMajor == 0 {
			return 0, fmt.Errorf("Minecraft %s: метаданные Mojang не содержат javaVersion.majorVersion; 0.17.0v3 требует точной версии Java %d", minecraftVersion, expected)
		}
		if metadataMajor != expected {
			return 0, fmt.Errorf("Несовпадение версии Java в метаданных Mojang для Minecraft %s (0.17.0v3): ожидалась Java %d, указана Java %d", minecraftVersion, expected, metadataMajor)
		}
		return metadataMajor, nil
	}
	if expected, enforced := expectedJavaMajorForVanilla0166(minecraftVersion); enforced {
		if metadataMajor == 0 {
			return 0, fmt.Errorf("Minecraft %s: метаданные Mojang не содержат javaVersion.majorVersion; 0.16.6 требует точной версии Java %d", minecraftVersion, expected)
		}
		if metadataMajor != expected {
			return 0, fmt.Errorf("Minecraft %s: Java не соответствует метаданным Mojang (ожидалось %d, получено %d)", minecraftVersion, expected, metadataMajor)
		}
		return metadataMajor, nil
	}
	if expected, enforced := expectedJavaMajorForVanilla0167(minecraftVersion); enforced {
		if metadataMajor == 0 {
			return 0, fmt.Errorf("Minecraft %s: метаданные Mojang не содержат javaVersion.majorVersion; 0.16.7 требует точной версии Java %d", minecraftVersion, expected)
		}
		if metadataMajor != expected {
			return 0, fmt.Errorf("Minecraft %s: Java не соответствует метаданным Mojang (ожидалось %d, получено %d)", minecraftVersion, expected, metadataMajor)
		}
		return metadataMajor, nil
	}
	if expected, enforced := expectedJavaMajorForVanilla0168(minecraftVersion); enforced {
		if metadataMajor == 0 {
			return 0, fmt.Errorf("Minecraft %s: метаданные Mojang не содержат javaVersion.majorVersion; 0.16.8 требует точной версии Java %d", minecraftVersion, expected)
		}
		if metadataMajor != expected {
			return 0, fmt.Errorf("Minecraft %s: Java не соответствует метаданным Mojang (ожидалось %d, получено %d)", minecraftVersion, expected, metadataMajor)
		}
		return metadataMajor, nil
	}
	if metadataMajor > 0 {
		return metadataMajor, nil
	}
	// Для неизвестных старых метаданных за пределами сертифицированного диапазона
	// Legacy Vanilla сохраняется прежний резервный механизм совместимости;
	// сертифицированные выпуски 1.x выше обрабатываются точной политикой Java 8.
	return 8, nil
}

func isLegacyVanillaJava8Release(version string) bool {
	major, minor, patch, ok := parseMinecraftReleaseVersion(version)
	return ok && major == 1 && (minor < 16 || (minor == 16 && patch <= 5))
}

func expectedJavaMajorForVanilla0170v2(version string) (int, bool) {
	expected, ok := java16_17Vanilla0170v2Releases[strings.TrimSpace(version)]
	return expected, ok
}

func expectedJavaMajorForVanilla0170v3(version string) (int, bool) {
	expected, ok := java21_25Vanilla0170v3Releases[strings.TrimSpace(version)]
	return expected, ok
}

func expectedJavaMajorForVanilla0166(version string) (int, bool) {
	major, minor, patch, ok := parseMinecraftReleaseVersion(version)
	if !ok || major != 1 {
		return 0, false
	}
	if minor == 17 && patch == 1 {
		return 16, true
	}
	if minor < 18 || minor > 20 {
		return 0, false
	}
	if minor == 20 && patch > 4 {
		return 0, false
	}
	return 17, true
}

func expectedJavaMajorForVanilla0167(version string) (int, bool) {
	major, minor, patch, ok := parseMinecraftReleaseVersion(version)
	if !ok || major != 1 {
		return 0, false
	}
	if minor == 20 {
		if patch == 5 || patch == 6 {
			return 21, true
		}
		return 0, false
	}
	if minor == 21 && patch >= 0 && patch <= 10 {
		return 21, true
	}
	return 0, false
}

func expectedJavaMajorForVanilla0168(version string) (int, bool) {
	major, minor, patch, ok := parseMinecraftReleaseVersion(version)
	if !ok || major != 26 {
		return 0, false
	}
	// Для 26.1.x и выпуска 26.3 требуется Java 25.
	if minor == 1 || (minor == 3 && patch == 0) {
		return 25, true
	}
	return 0, false
}

func parseMinecraftReleaseVersion(value string) (major, minor, patch int, ok bool) {
	parts := strings.Split(strings.TrimSpace(value), ".")
	if len(parts) < 2 || len(parts) > 3 {
		return 0, 0, 0, false
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil || major < 0 {
		return 0, 0, 0, false
	}
	minor, err = strconv.Atoi(parts[1])
	if err != nil || minor < 0 {
		return 0, 0, 0, false
	}
	if len(parts) == 3 {
		patch, err = strconv.Atoi(parts[2])
		if err != nil || patch < 0 {
			return 0, 0, 0, false
		}
	}
	return major, minor, patch, true
}

func validateVanillaRelativePath(rel string) error {
	rel = strings.ReplaceAll(rel, "\\", "/")
	clean := path.Clean(rel)
	if rel == "" || clean == "." || clean == ".." || clean != rel || strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "../") || strings.ContainsRune(rel, '\x00') {
		return fmt.Errorf("Небезопасный путь к файлу Vanilla: %q", rel)
	}
	return nil
}

func writeAtomicBytes(dst string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".nlpart"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_RDWR, mode)
	if err == nil {
		err = f.Sync()
		_ = f.Close()
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := replaceFileAtomicPortable(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func unionStrings(a, b []string) []string {
	return uniqueStrings(append(append([]string{}, a...), b...))
}

func uniqueStrings(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" && !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	sort.Strings(out)
	return out
}
