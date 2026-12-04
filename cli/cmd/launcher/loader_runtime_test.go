package main

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestFabricAndQuiltMaterializersProduceConsumableClientTree(t *testing.T) {
	for _, tc := range []struct {
		loader        string
		loaderVersion string
		mainClass     string
		coordinate    string
	}{
		{loader: "fabric", loaderVersion: "0.16.10", mainClass: "net.fabricmc.loader.impl.launch.knot.KnotClient", coordinate: "net.fabricmc:fabric-loader:0.16.10"},
		{loader: "quilt", loaderVersion: "0.27.1", mainClass: "org.quiltmc.loader.impl.launch.knot.KnotClient", coordinate: "org.quiltmc:quilt-loader:0.27.1"},
	} {
		t.Run(tc.loader, func(t *testing.T) {
			clientJar := []byte("minecraft-client")
			asset := []byte("minecraft-asset")
			assetHash := sha1HexLocal(asset)
			loaderJar := []byte(tc.loader + "-loader-jar")
			if tc.loader == "fabric" {
				loaderJar = testFabricLoaderJar(t, tc.loaderVersion, testFabricNestedJar(t))
			}
			loaderSHA1 := sha1HexLocal(loaderJar)

			mux := http.NewServeMux()
			server := httptest.NewServer(mux)
			defer server.Close()
			base := server.URL

			assetIndex := map[string]any{"objects": map[string]any{"test.txt": map[string]any{"hash": assetHash, "size": len(asset)}}}
			assetIndexBytes, _ := json.Marshal(assetIndex)
			version := map[string]any{
				"id": "test-vanilla", "type": "release", "mainClass": "net.minecraft.client.main.Main", "assets": "test-assets",
				"assetIndex":  map[string]any{"id": "test-assets", "url": base + "/asset-index.json", "sha1": sha1HexLocal(assetIndexBytes), "size": len(assetIndexBytes)},
				"downloads":   map[string]any{"client": map[string]any{"url": base + "/client.jar", "sha1": sha1HexLocal(clientJar), "size": len(clientJar)}},
				"javaVersion": map[string]any{"majorVersion": 21},
				"arguments": map[string]any{
					"jvm":  []any{"-Djava.library.path=${natives_directory}", "-cp", "${classpath}"},
					"game": []any{"--username", "${auth_player_name}", "--version", "${version_name}"},
				},
				"libraries": []any{},
			}
			versionBytes, _ := json.Marshal(version)
			manifest := MojangVersionManifest{Latest: map[string]string{"release": "test-vanilla"}, Versions: []MojangManifestVersion{{ID: "test-vanilla", Type: "release", URL: base + "/version.json", SHA1: sha1HexLocal(versionBytes)}}}
			manifestBytes, _ := json.Marshal(manifest)

			metaBase := base + "/" + tc.loader + "/meta"
			profileID := tc.loader + "-loader-" + tc.loaderVersion + "-test-vanilla"
			profile := map[string]any{
				"id": profileID, "inheritsFrom": "test-vanilla", "type": "release", "mainClass": tc.mainClass,
				"arguments": map[string]any{"game": []any{"--" + tc.loader + ".test", "true"}, "jvm": []any{"-Dlauncherloader=" + tc.loader}},
				"libraries": []any{map[string]any{"name": tc.coordinate, "url": base + "/maven"}},
			}
			profileBytes, _ := json.Marshal(profile)
			loaderListBytes, _ := json.Marshal([]any{map[string]any{"loader": map[string]any{"version": tc.loaderVersion, "stable": true, "maven": tc.coordinate}}})
			var metadataRequests atomic.Int32
			var profileRequests atomic.Int32
			var profileUp atomic.Bool
			profileUp.Store(true)
			mavenPath, err := strictMavenPath(tc.coordinate)
			if err != nil {
				t.Fatal(err)
			}

			mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(manifestBytes) })
			mux.HandleFunc("/version.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(versionBytes) })
			mux.HandleFunc("/client.jar", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(clientJar) })
			mux.HandleFunc("/asset-index.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(assetIndexBytes) })
			mux.HandleFunc("/assets/"+assetHash[:2]+"/"+assetHash, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(asset) })
			mux.HandleFunc("/"+tc.loader+"/meta/versions/loader/test-vanilla", func(w http.ResponseWriter, r *http.Request) { metadataRequests.Add(1); _, _ = w.Write(loaderListBytes) })
			mux.HandleFunc("/"+tc.loader+"/meta/versions/loader/test-vanilla/"+tc.loaderVersion+"/profile/json", func(w http.ResponseWriter, r *http.Request) {
				profileRequests.Add(1)
				if !profileUp.Load() {
					http.Error(w, "profile upstream unavailable", http.StatusServiceUnavailable)
					return
				}
				_, _ = w.Write(profileBytes)
			})
			mux.HandleFunc("/maven/"+mavenPath, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(loaderJar) })
			mux.HandleFunc("/maven/"+mavenPath+".sha1", func(w http.ResponseWriter, r *http.Request) { _, _ = fmt.Fprintln(w, loaderSHA1) })

			dir := t.TempDir()
			result, err := installMetaLoader(context.Background(), loaderMaterializeOptions{
				Loader: tc.loader, MinecraftVersion: "latest-release", LoaderVersion: "latest-stable", ClientDir: dir,
				VersionManifest: base + "/manifest.json", AssetBaseURL: base + "/assets", LibraryBaseURL: base + "/libraries", MetaBaseURL: metaBase,
				Targets: []vanillaTarget{currentVanillaTarget()}, Workers: 3, StrictUpstream: true, HTTPClient: server.Client(),
			})
			if err != nil {
				t.Fatal(err)
			}
			if result.Status != "installed-and-verified" || result.LoaderVersion != tc.loaderVersion || result.MainClass != tc.mainClass {
				t.Fatalf("Неожиданный результат: %+v", result)
			}
			if result.ResolutionPinned || !compatibilitySHA256RE.MatchString(result.ResolutionLockSHA256) || !compatibilitySHA256RE.MatchString(result.ReproducibilitySHA256) {
				t.Fatalf("Первая подготовка не создала корректный файл фиксации версий: %+v", result)
			}
			if got := metadataRequests.Load(); got != 1 {
				t.Fatalf("После первой подготовки выполнено %d запросов метаданных вместо одного", got)
			}
			for _, rel := range []string{
				"versions/test-vanilla/test-vanilla.json",
				"versions/test-vanilla/test-vanilla.jar",
				"versions/" + profileID + "/" + profileID + ".json",
				"libraries/" + mavenPath,
			} {
				if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel))); err != nil {
					t.Fatalf("Не найден файл или компонент %s: %v", rel, err)
				}
			}
			profileDisk, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(result.ProfilePath)))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(profileDisk), `: null`) {
				t.Fatalf("В подготовленном профиле загрузчика коллекции имеют значение null: %s", profileDisk)
			}
			var resolved loaderVersionProfile
			if err := json.Unmarshal(profileDisk, &resolved); err != nil {
				t.Fatal(err)
			}
			artifact := resolved.Libraries[0].Downloads.Artifact
			if artifact.SHA1 != loaderSHA1 || artifact.Size != int64(len(loaderJar)) || artifact.URL == "" {
				t.Fatalf("Артефакт загрузчика не закреплён в профиле: %+v", artifact)
			}

			packageManifest := filepath.Join(t.TempDir(), "package.json")
			args := []string{
				"--minecraft", "test-vanilla", "--loader-version", "latest-stable", "--client-dir", dir,
				"--version-manifest", base + "/manifest.json", "--asset-base-url", base + "/assets", "--library-base-url", base + "/libraries",
				"--meta-base-url", metaBase, "--target", currentVanillaTarget().OS + "/" + currentVanillaTarget().Arch,
				"--project", "test-project", "--profile", tc.loader, "--channel", "stable", "--version", "1.0.0", "--output", packageManifest,
			}
			if err := handleRuntimeLoaderPackage(tc.loader, args); err != nil {
				t.Fatalf("Ошибка пакета %s: %v", tc.loader, err)
			}
			if got := metadataRequests.Load(); got != 1 {
				t.Fatalf("Повторный запуск с закреплённой версией повторно запросил изменяемые метаданные: запросов=%d, ожидался 1", got)
			}
			var wrapperRaw map[string]json.RawMessage
			rawPackage, err := os.ReadFile(packageManifest)
			if err != nil || json.Unmarshal(rawPackage, &wrapperRaw) != nil {
				t.Fatalf("Ошибка чтения оболочки пакета: %v", err)
			}
			if tc.loader == "fabric" {
				var packaged ClientPackageManifest
				if err := json.Unmarshal(wrapperRaw["manifest"], &packaged); err != nil {
					t.Fatal(err)
				}
				found := false
				for _, file := range packaged.Files {
					if strings.HasPrefix(file.Path, fabricProcessedDir+"/mixinextras-0.5.5-") {
						found = file.Required && file.SHA256 == sha256HexBytes(testFabricNestedJar(t))
					}
				}
				if !found {
					t.Fatal("Проверенный вложенный JAR отсутствует в пакете Fabric")
				}
			}
			var replay loaderMaterializeResult
			if err := json.Unmarshal(wrapperRaw[tc.loader], &replay); err != nil {
				t.Fatalf("Ошибка декодирования повторного запуска: %v", err)
			}
			if !replay.ResolutionPinned || replay.ResolutionLockSHA256 != result.ResolutionLockSHA256 || replay.ReproducibilitySHA256 != result.ReproducibilitySHA256 {
				t.Fatalf("Изменение идентичности при повторном запуске: первый=%+v, повтор=%+v", result, replay)
			}
			if !replay.PayloadCacheHit {
				t.Fatalf("Повторный запуск не использовал адресуемый по содержимому кэш профиля загрузчика: %+v", replay)
			}
			profileUp.Store(false)
			if err := os.Remove(filepath.Join(dir, filepath.FromSlash(result.ProfilePath))); err != nil {
				t.Fatalf("Ошибка удаления созданного профиля Runtime перед восстановлением: %v", err)
			}
			recovered, err := installMetaLoader(context.Background(), loaderMaterializeOptions{
				Loader: tc.loader, MinecraftVersion: "test-vanilla", LoaderVersion: "latest-stable", ClientDir: dir,
				VersionManifest: base + "/manifest.json", AssetBaseURL: base + "/assets", LibraryBaseURL: base + "/libraries", MetaBaseURL: metaBase,
				Targets: []vanillaTarget{currentVanillaTarget()}, Workers: 2, StrictUpstream: true, LoaderCacheOnly: true, HTTPClient: server.Client(),
			})
			if err != nil {
				t.Fatalf("Не удалось восстановить загрузчик только из кэша: %v", err)
			}
			if !recovered.ResolutionPinned || !recovered.LoaderCacheOnly || !recovered.PayloadCacheHit || !recovered.UpstreamRecoveryUsed || recovered.ReproducibilitySHA256 != result.ReproducibilitySHA256 {
				t.Fatalf("Некорректное подтверждение восстановления из кэша: %+v", recovered)
			}
			if got := profileRequests.Load(); got != 1 {
				t.Fatalf("Повторный запуск из кэша обратился к источнику профиля: запросов=%d, ожидался 1", got)
			}
			pkg, err := readClientPackageManifest(packageManifest)
			if err != nil {
				t.Fatal(err)
			}
			seenProfile, seenLoaderJar := false, false
			for _, file := range pkg.Files {
				if strings.HasPrefix(file.Path, ".launcher/") {
					t.Fatalf("Локальное состояние загрузчика попало в пакет: %s", file.Path)
				}
				seenProfile = seenProfile || file.Path == result.ProfilePath
				seenLoaderJar = seenLoaderJar || file.Path == "libraries/"+mavenPath
			}
			if !seenProfile || !seenLoaderJar {
				t.Fatalf("В пакете отсутствуют артефакты загрузчика: профиль=%v, loaderJar=%v", seenProfile, seenLoaderJar)
			}
			raw, err := os.ReadFile(packageManifest)
			if err != nil {
				t.Fatal(err)
			}
			var wrapper map[string]any
			if err := json.Unmarshal(raw, &wrapper); err != nil {
				t.Fatal(err)
			}
			settings := wrapper["manifestSettings"].(map[string]any)
			minecraft := settings["minecraft"].(map[string]any)
			if minecraft["loader"] != tc.loader || minecraft["loaderVersion"] != tc.loaderVersion {
				t.Fatalf("Некорректные настройки манифеста: %+v", minecraft)
			}
		})
	}
}

func TestMojangMetadataJSONOmitsAbsentCollectionsInsteadOfNull(t *testing.T) {
	payload := MojangVersionFile{
		ID:        "loader-child",
		MainClass: "example.LoaderMain",
		Libraries: []MojangLibrary{{
			Name:      "example:loader:1.0",
			Downloads: MojangLibraryDownloads{Artifact: MojangDownload{Path: "example/loader/1.0/loader-1.0.jar"}},
		}},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `:null`) || strings.Contains(string(raw), `: null`) {
		t.Fatalf("Отсутствующая коллекция метаданных Mojang записана как null: %s", raw)
	}
}

func TestLoaderVersionSelectionAndMavenValidation(t *testing.T) {
	if _, err := strictMavenPath("broken"); err == nil {
		t.Fatal("Приняты некорректные координаты Maven")
	}
	if got, err := strictMavenPath("net.fabricmc:fabric-loader:0.16.10"); err != nil || got != "net/fabricmc/fabric-loader/0.16.10/fabric-loader-0.16.10.jar" {
		t.Fatalf("Неожиданный путь Maven: %q, %v", got, err)
	}
	if parseSHA1Sidecar("not-a-sha") != "" {
		t.Fatal("Принят некорректный сопроводительный файл")
	}
	if parseSHA1Sidecar(strings.Repeat("a", 40)+"  file.jar") != strings.Repeat("a", 40) {
		t.Fatal("Корректный сопроводительный файл не разобран")
	}
}

func sha1HexLocal(data []byte) string {
	h := sha1.Sum(data)
	return hex.EncodeToString(h[:])
}

func TestQuiltLatestStableSelectionUsesStableSemVerWhenMetaOmitsStableFlag(t *testing.T) {
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	defer server.Close()

	payload, err := json.Marshal([]any{
		map[string]any{"loader": map[string]any{"version": "0.32.0-beta.3", "maven": "org.quiltmc:quilt-loader:0.32.0-beta.3"}},
		map[string]any{"loader": map[string]any{"version": "0.31.0", "maven": "org.quiltmc:quilt-loader:0.31.0"}},
		map[string]any{"loader": map[string]any{"version": "0.30.2", "maven": "org.quiltmc:quilt-loader:0.30.2"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	mux.HandleFunc("/versions/loader/1.21.1", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	})

	entry, err := resolveMetaLoaderVersion(context.Background(), server.Client(), "quilt", server.URL, "1.21.1", "latest-stable")
	if err != nil {
		t.Fatal(err)
	}
	if entry.Loader.Version != "0.31.0" {
		t.Fatalf("Последняя стабильная версия выбрана как %q, ожидалась 0.31.0", entry.Loader.Version)
	}
}

func TestForgeLegacyUniversalMissingSidecarRequiresVerifiedEmbeddedInstaller(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	coordinate := "net.minecraftforge:forge:1.7.10-10.13.4.1614"
	bundle := installerBundle{
		LegacyMode: "legacy-v1-universal",
		Profile: forgeInstallerProfile{Libraries: []MojangLibrary{
			{Name: coordinate, URL: server.URL},
		}},
	}
	ctx := context.Background()
	const rel = "net/minecraftforge/forge/1.7.10-10.13.4.1614/forge-1.7.10-10.13.4.1614-universal.jar"
	if err := verifyForgeLegacyUniversal(ctx, server.Client(), coordinate, rel, strings.Repeat("a", 40), bundle, true, true); err != nil {
		t.Fatalf("Проверенный встроенный универсальный пакет должен наследовать целостность установщика: %v", err)
	}
	if err := verifyForgeLegacyUniversal(ctx, server.Client(), coordinate, rel, strings.Repeat("a", 40), bundle, true, false); err == nil {
		t.Fatal("Отсутствие сопроводительного файла принято без проверки подлинности установщика")
	}
	server.Close()
}

func TestQuiltLatestStableSelectionHandlesUnsortedMetaAndJava25(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[
			{"loader":{"version":"0.24.0","maven":"org.quiltmc:quilt-loader:0.24.0"}},
			{"loader":{"version":"0.30.0-beta.4","maven":"org.quiltmc:quilt-loader:0.30.0-beta.4"}},
			{"loader":{"version":"0.29.2","maven":"org.quiltmc:quilt-loader:0.29.2"}},
			{"loader":{"version":"0.30.0","maven":"org.quiltmc:quilt-loader:0.30.0"}},
			{"loader":{"version":"0.9.9","maven":"org.quiltmc:quilt-loader:0.9.9"}}
		]`))
	}))
	defer server.Close()
	entry, err := resolveMetaLoaderVersion(context.Background(), server.Client(), "quilt", server.URL, "26.3", "latest-stable")
	if err != nil {
		t.Fatal(err)
	}
	if entry.Loader.Version != "0.30.0" {
		t.Fatalf("Метаданные Quilt от старых версий вернули %q вместо новейшего стабильного загрузчика", entry.Loader.Version)
	}
}

func TestQuiltLatestStableFailsClosedWhenMetaContainsOnlyPrereleases(t *testing.T) {
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	defer server.Close()

	payload := []byte(`[{"loader":{"version":"0.32.0-beta.3","maven":"org.quiltmc:quilt-loader:0.32.0-beta.3"}}]`)
	mux.HandleFunc("/versions/loader/26.3", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	})

	if _, err := resolveMetaLoaderVersion(context.Background(), server.Client(), "quilt", server.URL, "26.3", "latest-stable"); err == nil || !strings.Contains(err.Error(), "нет совместимого загрузчика latest-stable") {
		t.Fatalf("Последняя стабильная версия должна отклонять метаданные Quilt только с предварительными релизами; получено: %v", err)
	}
	entry, err := resolveMetaLoaderVersion(context.Background(), server.Client(), "quilt", server.URL, "26.3", "0.32.0-beta.3")
	if err != nil {
		t.Fatalf("Выбор точного предварительного релиза Quilt должен поддерживаться: %v", err)
	}
	if entry.Loader.Version != "0.32.0-beta.3" {
		t.Fatalf("Несовпадение точной версии загрузчика Quilt: %s", entry.Loader.Version)
	}
}

func TestQuiltUnsupportedMinecraftVersion404StaysFailClosed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer server.Close()
	_, _, _, err := resolveMetaLoaderVersionWithEvidence(context.Background(), server.Client(), "quilt", server.URL, "1.14.3", "latest-stable")
	if err == nil || !strings.Contains(err.Error(), "1.14.3") || !strings.Contains(err.Error(), "HTTP 404") || !strings.Contains(err.Error(), "индексе совместимости поставщика") {
		t.Fatalf("Отсутствующий релиз Quilt должен давать понятную ошибку источника: %v", err)
	}
}
