package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func sha1hex(data []byte) string {
	sum := sha1.Sum(data)
	return hex.EncodeToString(sum[:])
}

func testNativeZip(t *testing.T) []byte {
	t.Helper()
	return testNamedNativeZip(t, "libtest-native.bin", []byte("native-binary"))
}

func testNamedNativeZip(t *testing.T, name string, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	meta, err := zw.Create("META-INF/MANIFEST.MF")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = meta.Write([]byte("Manifest-Version: 1.0\n"))
	native, err := zw.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = native.Write(payload)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestInstallVanillaMaterializesVerifiedClient(t *testing.T) {
	clientJar := []byte("fake-client-jar")
	libraryJar := []byte("fake-library-jar")
	nativeJar := testNativeZip(t)
	legacyNativeJar := testNamedNativeZip(t, "liblegacy-native.bin", []byte("legacy-native-binary"))
	modernNativeJar := testNamedNativeZip(t, "libmodern-native.bin", []byte("modern-native-binary"))
	logging := []byte("<Configuration/>")
	asset := []byte("asset-object")
	assetHash := sha1hex(asset)
	target := currentVanillaTarget()
	classifier := "natives-" + target.OS
	if target.Arch == "aarch64" {
		classifier += "-arm64"
	}
	modernClassifier := classifier
	if target.OS == "osx" {
		modernClassifier = strings.Replace(classifier, "natives-osx", "natives-macos", 1)
	}

	var base string
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	defer server.Close()
	base = server.URL

	assetIndex := map[string]any{
		"objects": map[string]any{
			"minecraft/lang/en_us.json": map[string]any{"hash": assetHash, "size": len(asset)},
		},
	}
	assetIndexBytes, _ := json.Marshal(assetIndex)

	version := map[string]any{
		"id":          "test-vanilla",
		"type":        "release",
		"mainClass":   "net.minecraft.client.main.Main",
		"assets":      "test-assets",
		"assetIndex":  map[string]any{"id": "test-assets", "url": base + "/asset-index.json", "sha1": sha1hex(assetIndexBytes), "size": len(assetIndexBytes)},
		"downloads":   map[string]any{"client": map[string]any{"url": base + "/client.jar", "sha1": sha1hex(clientJar), "size": len(clientJar)}},
		"javaVersion": map[string]any{"majorVersion": 21},
		"arguments": map[string]any{
			"jvm":  []any{"-Djava.library.path=${natives_directory}", "-cp", "${classpath}"},
			"game": []any{"--username", "${auth_player_name}", "--version", "${version_name}"},
		},
		"libraries": []any{
			map[string]any{
				"name": "org.example:testlib:1.0",
				"downloads": map[string]any{
					"artifact":    map[string]any{"path": "org/example/testlib/1.0/testlib-1.0.jar", "url": base + "/library.jar", "sha1": sha1hex(libraryJar), "size": len(libraryJar)},
					"classifiers": map[string]any{classifier: map[string]any{"path": "org/example/testlib/1.0/testlib-1.0-" + classifier + ".jar", "url": base + "/native.jar", "sha1": sha1hex(nativeJar), "size": len(nativeJar)}},
				},
				"natives": map[string]any{target.OS: classifier},
				"extract": map[string]any{"exclude": []any{"META-INF/"}},
			},
			map[string]any{
				"name": "org.lwjgl.lwjgl:lwjgl-platform:2.9.1",
				"downloads": map[string]any{
					"classifiers": map[string]any{classifier: map[string]any{"path": "org/lwjgl/lwjgl/lwjgl-platform/2.9.1/lwjgl-platform-2.9.1-" + classifier + ".jar", "url": base + "/legacy-native.jar", "sha1": sha1hex(legacyNativeJar), "size": len(legacyNativeJar)}},
				},
				"natives": map[string]any{target.OS: classifier},
				"extract": map[string]any{"exclude": []any{"META-INF/"}},
			},
			map[string]any{
				"name": "org.lwjgl:lwjgl-glfw:3.4.1:" + modernClassifier,
				"downloads": map[string]any{
					"artifact": map[string]any{"path": "org/lwjgl/lwjgl-glfw/3.4.1/lwjgl-glfw-3.4.1-" + modernClassifier + ".jar", "url": base + "/modern-native.jar", "sha1": sha1hex(modernNativeJar), "size": len(modernNativeJar)},
				},
			},
		},
		"logging": map[string]any{"client": map[string]any{"argument": "-Dlog4j.configurationFile=${path}", "file": map[string]any{"id": "client-test.xml", "url": base + "/logging.xml", "sha1": sha1hex(logging), "size": len(logging)}}},
	}
	// Exercise actual installVanilla -> buildClientPackage, not only extraction.
	var jnaExpected []byte
	if target.OS == "linux" && (target.Arch == "x86_64" || target.Arch == "aarch64") {
		prefix, machine := "linux-x86-64", elf.EM_X86_64
		if target.Arch == "aarch64" {
			prefix, machine = "linux-aarch64", elf.EM_AARCH64
		}
		jnaExpected = jnaELF(machine)
		jnaJar := testNamedNativeZip(t, "com/sun/jna/"+prefix+"/libjnidispatch.so", jnaExpected)
		version["libraries"] = append(version["libraries"].([]any), map[string]any{
			"name": "net.java.dev.jna:jna:5.14.0",
			"downloads": map[string]any{"artifact": map[string]any{
				"path": "net/java/dev/jna/jna/5.14.0/jna-5.14.0.jar", "url": base + "/jna.jar", "sha1": sha1hex(jnaJar), "size": len(jnaJar),
			}},
		})
		mux.HandleFunc("/jna.jar", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(jnaJar) })
	}
	versionBytes, _ := json.Marshal(version)
	manifest := MojangVersionManifest{
		Latest:   map[string]string{"release": "test-vanilla", "snapshot": "test-vanilla"},
		Versions: []MojangManifestVersion{{ID: "test-vanilla", Type: "release", URL: base + "/version.json", SHA1: sha1hex(versionBytes)}},
	}
	manifestBytes, _ := json.Marshal(manifest)

	mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(manifestBytes) })
	mux.HandleFunc("/version.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(versionBytes) })
	mux.HandleFunc("/client.jar", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(clientJar) })
	mux.HandleFunc("/library.jar", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(libraryJar) })
	mux.HandleFunc("/native.jar", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(nativeJar) })
	mux.HandleFunc("/legacy-native.jar", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(legacyNativeJar) })
	mux.HandleFunc("/modern-native.jar", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(modernNativeJar) })
	mux.HandleFunc("/asset-index.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(assetIndexBytes) })
	mux.HandleFunc("/logging.xml", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(logging) })
	mux.HandleFunc(fmt.Sprintf("/assets/%s/%s", assetHash[:2], assetHash), func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(asset) })

	dir := t.TempDir()
	result, err := installVanilla(context.Background(), vanillaInstallOptions{
		MinecraftVersion: "latest-release",
		ClientDir:        dir,
		VersionManifest:  base + "/manifest.json",
		AssetBaseURL:     base + "/assets",
		LibraryBaseURL:   base + "/libraries",
		Targets:          []vanillaTarget{target},
		Workers:          4,
		StrictUpstream:   true,
		HTTPClient:       server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "installed-and-verified" || result.MinecraftVersion != "test-vanilla" || result.JavaMajorVersion != 21 {
		t.Fatalf("Неожиданный результат: %+v", result)
	}
	required := []string{
		"versions/test-vanilla/test-vanilla.json",
		"versions/test-vanilla/test-vanilla.jar",
		"libraries/org/example/testlib/1.0/testlib-1.0.jar",
		"libraries/org/example/testlib/1.0/testlib-1.0-" + classifier + ".jar",
		"assets/indexes/test-assets.json",
		"assets/objects/" + assetHash[:2] + "/" + assetHash,
		"assets/log_configs/client-test.xml",
		"natives/" + target.OS + "/" + target.Arch + "/libtest-native.bin",
		"natives/" + target.OS + "/" + target.Arch + "/liblegacy-native.bin",
		"natives/" + target.OS + "/" + target.Arch + "/libmodern-native.bin",
		".launcher/vanilla-install.json",
	}
	for _, rel := range required {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("Не найден файл или компонент %s: %v", rel, err)
		}
	}

	for _, file := range result.Files {
		if file.Path == "libraries/org/lwjgl/lwjgl/lwjgl-platform/2.9.1/lwjgl-platform-2.9.1.jar" {
			t.Fatalf("Библиотека старого формата только с классификатором ошибочно добавлена в Classpath: %+v", file)
		}
		if file.Path == "libraries/org/lwjgl/lwjgl-glfw/3.4.1/lwjgl-glfw-3.4.1-"+classifier+".jar" && file.Kind != "native-archive" {
			t.Fatalf("Современный нативный артефакт Mojang не отмечен как нативный архив: %+v", file)
		}
	}

	staleNative := filepath.Join(dir, "natives", target.OS, target.Arch, "stale-from-previous-run.bin")
	if err := os.WriteFile(staleNative, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}

	second, err := installVanilla(context.Background(), vanillaInstallOptions{
		MinecraftVersion: "test-vanilla", ClientDir: dir, VersionManifest: base + "/manifest.json",
		AssetBaseURL: base + "/assets", LibraryBaseURL: base + "/libraries", Targets: []vanillaTarget{target}, Workers: 2,
		StrictUpstream: true, HTTPClient: server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if second.Cached == 0 {
		t.Fatalf("Ожидалось использование кэша при повторной установке: %+v", second)
	}
	if _, err := os.Stat(staleNative); !os.IsNotExist(err) {
		t.Fatalf("Устаревший нативный файл остался после повторной подготовки: %v", err)
	}

	packagePath := filepath.Join(t.TempDir(), "client-package.json")
	if err := handleRuntimeVanillaPackage([]string{
		"--minecraft", "test-vanilla",
		"--client-dir", dir,
		"--version-manifest", base + "/manifest.json",
		"--asset-base-url", base + "/assets",
		"--library-base-url", base + "/libraries",
		"--target", target.OS + "/" + target.Arch,
		"--project", "test-project",
		"--profile", "vanilla",
		"--channel", "stable",
		"--version", "1.0.0",
		"--output", packagePath,
	}); err != nil {
		t.Fatalf("Ошибка подготовки пакета Vanilla: %v", err)
	}
	packageManifest, err := readClientPackageManifest(packagePath)
	if err != nil {
		t.Fatalf("Созданный пакет невозможно использовать: %v", err)
	}
	if packageManifest.ProjectID != "test-project" || packageManifest.Version != "1.0.0" {
		t.Fatalf("Неожиданный состав созданного пакета: %+v", packageManifest)
	}
	if jnaExpected != nil {
		jnaPath := "natives/" + target.OS + "/" + target.Arch + "/jna/5.14.0/libjnidispatch.so"
		want := fmt.Sprintf("%x", sha256.Sum256(jnaExpected))
		found := false
		for _, f := range packageManifest.Files {
			if f.Path == jnaPath {
				found = f.Required && f.SHA256 == want && f.Size == int64(len(jnaExpected))
			}
		}
		if !found {
			t.Fatal("Подписываемый пакет не содержит проверенный обязательный модуль JNA")
		}
	}
	seenLogging, seenNative := false, false
	for _, file := range packageManifest.Files {
		if strings.HasPrefix(file.Path, ".launcher/") {
			t.Fatalf("Локальное состояние Vanilla попало в клиентский пакет: %s", file.Path)
		}
		seenLogging = seenLogging || file.Path == "assets/log_configs/client-test.xml"
		seenNative = seenNative || file.Path == "natives/"+target.OS+"/"+target.Arch+"/libtest-native.bin"
	}
	if !seenLogging || !seenNative {
		t.Fatalf("В созданном пакете отсутствуют артефакты Runtime: журналирование=%v, нативные=%v", seenLogging, seenNative)
	}
	raw, err := os.ReadFile(packagePath)
	if err != nil {
		t.Fatal(err)
	}
	var wrapper map[string]any
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		t.Fatal(err)
	}
	if _, ok := wrapper["manifestSettings"]; !ok {
		t.Fatal("Пакет Vanilla не содержит manifestSettings")
	}
}

func TestInstallVanillaPre16AliasAndVirtualAssets(t *testing.T) {
	clientJar := []byte("legacy-client-jar")
	asset := []byte("legacy-sound")
	assetHash := sha1hex(asset)

	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	defer server.Close()
	base := server.URL

	assetIndex := map[string]any{
		"objects": map[string]any{
			"sound/random/click.ogg": map[string]any{"hash": assetHash, "size": len(asset)},
		},
	}
	assetIndexBytes, _ := json.Marshal(assetIndex)
	versionDoc := map[string]any{
		"id":        "1.0",
		"type":      "release",
		"mainClass": "net.minecraft.launchwrapper.Launch",
		"assets":    "pre-1.6",
		"assetIndex": map[string]any{
			"id": "pre-1.6", "url": base + "/pre-1.6.json", "sha1": sha1hex(assetIndexBytes), "size": len(assetIndexBytes),
		},
		"downloads": map[string]any{
			"client": map[string]any{"url": base + "/client.jar", "sha1": sha1hex(clientJar), "size": len(clientJar)},
		},
		"javaVersion":        map[string]any{"majorVersion": 8},
		"libraries":          []any{},
		"minecraftArguments": "${auth_player_name} ${auth_session} --gameDir ${game_directory} --assetsDir ${game_assets}",
	}
	versionBytes, _ := json.Marshal(versionDoc)
	manifest := MojangVersionManifest{
		Latest:   map[string]string{"release": "1.0", "snapshot": "1.0"},
		Versions: []MojangManifestVersion{{ID: "1.0", Type: "release", URL: base + "/1.0.json", SHA1: sha1hex(versionBytes)}},
	}
	manifestBytes, _ := json.Marshal(manifest)

	mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(manifestBytes) })
	mux.HandleFunc("/1.0.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(versionBytes) })
	mux.HandleFunc("/client.jar", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(clientJar) })
	mux.HandleFunc("/pre-1.6.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(assetIndexBytes) })
	mux.HandleFunc("/assets/"+assetHash[:2]+"/"+assetHash, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(asset) })

	dir := t.TempDir()
	stale := filepath.Join(dir, "assets", "virtual", "pre-1.6", "stale.txt")
	if err := os.MkdirAll(filepath.Dir(stale), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stale, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}

	result, err := installVanilla(context.Background(), vanillaInstallOptions{
		MinecraftVersion: "1.0.0",
		ClientDir:        dir,
		VersionManifest:  base + "/manifest.json",
		AssetBaseURL:     base + "/assets",
		Targets:          []vanillaTarget{currentVanillaTarget()},
		Workers:          2,
		StrictUpstream:   true,
		HTTPClient:       server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.MinecraftVersion != "1.0" || result.JavaMajorVersion != 8 {
		t.Fatalf("Неожиданный канонический результат для устаревшего клиента: %+v", result)
	}
	virtualAsset := filepath.Join(dir, "assets", "virtual", "pre-1.6", "sound", "random", "click.ogg")
	if got, err := os.ReadFile(virtualAsset); err != nil || !bytes.Equal(got, asset) {
		t.Fatalf("Виртуальный ресурс версии до 1.6 отсутствует или повреждён: %v, %q", err, got)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("Устаревший виртуальный ресурс до версии 1.6 остался после пересборки: %v", err)
	}
	found := false
	for _, file := range result.Files {
		if file.Path == "assets/virtual/pre-1.6/sound/random/click.ogg" && file.Kind == "virtual-asset" {
			found = true
		}
	}
	if !found {
		t.Fatalf("Виртуальный ресурс не привязан к подтверждению установки: %+v", result.Files)
	}
}

func TestExtractNativeJarRejectsTraversal(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	entry, err := zw.Create("../escape.dll")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = entry.Write([]byte("bad"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "native.jar")
	if err := os.WriteFile(archive, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := extractNativeJar(archive, filepath.Join(t.TempDir(), "natives"), nil); err == nil {
		t.Fatal("Принят архив с обходом каталогов")
	}
}

func TestValidateRemoteURLRejectsPlainHTTPExceptLoopback(t *testing.T) {
	if err := validateRemoteURL("http://example.com/file.jar"); err == nil {
		t.Fatal("небезопасное соединение HTTP было принято")
	}
	if err := validateRemoteURL("http://127.0.0.1:8080/file.jar"); err != nil {
		t.Fatalf("Локальный HTTP ошибочно отклонён: %v", err)
	}
	if err := validateRemoteURL("https://example.com/file.jar"); err != nil {
		t.Fatalf("Отклонён HTTPS: %v", err)
	}
}

func TestJavaMajorFromVersionEnforcesJava16And17VanillaRange(t *testing.T) {
	cases := []struct {
		version string
		major   int
	}{
		{"1.17.1", 16},
		{"1.18.2", 17},
		{"1.19.4", 17},
		{"1.20.1", 17},
		{"1.20.2", 17},
		{"1.20.4", 17},
	}
	for _, tc := range cases {
		t.Run(tc.version, func(t *testing.T) {
			got, err := javaMajorFromVersion(tc.version, MojangVersionFile{JavaVersion: map[string]any{"majorVersion": float64(tc.major)}})
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.major {
				t.Fatalf("Minecraft %s: Java=%d, ожидалось %d", tc.version, got, tc.major)
			}
			if _, err := javaMajorFromVersion(tc.version, MojangVersionFile{JavaVersion: map[string]any{"majorVersion": float64(tc.major + 1)}}); err == nil {
				t.Fatalf("Minecraft %s принял неподходящую основную версию Java", tc.version)
			}
			if _, err := javaMajorFromVersion(tc.version, MojangVersionFile{}); err == nil {
				t.Fatalf("Minecraft %s принят без javaVersion.majorVersion", tc.version)
			}
		})
	}

	legacy, err := javaMajorFromVersion("1.16.5", MojangVersionFile{})
	if err != nil || legacy != 8 {
		t.Fatalf("Изменён резервный выбор Java для старого клиента: версия=%d, ошибка=%v", legacy, err)
	}
}

func TestJavaMajorFromVersionEnforces0170v2Grid(t *testing.T) {
	want := map[string]int{
		"1.17": 16,
		"1.18": 17, "1.18.1": 17,
		"1.19": 17, "1.19.1": 17, "1.19.2": 17, "1.19.3": 17,
		"1.20": 17, "1.20.3": 17,
	}
	if len(java16_17Vanilla0170v2Releases) != len(want) {
		t.Fatalf("Список релизов Java 16/17 для 0.17.0v2 содержит %d записей вместо %d", len(java16_17Vanilla0170v2Releases), len(want))
	}
	for version, major := range want {
		expected, ok := expectedJavaMajorForVanilla0170v2(version)
		if !ok || expected != major {
			t.Fatalf("Minecraft %s 0.17.0v2: Java=%d, доступность=%v; ожидалось %d/true", version, expected, ok, major)
		}
		got, err := javaMajorFromVersion(version, MojangVersionFile{JavaVersion: map[string]any{"majorVersion": float64(major)}})
		if err != nil || got != major {
			t.Fatalf("Minecraft %s Java=%d, ошибка=%v, ожидалось %d", version, got, err, major)
		}
		if _, err := javaMajorFromVersion(version, MojangVersionFile{}); err == nil || !strings.Contains(err.Error(), "0.17.0v2") {
			t.Fatalf("Minecraft %s принят без метаданных Java: %v", version, err)
		}
		wrong := 17
		if major == 17 {
			wrong = 16
		}
		if _, err := javaMajorFromVersion(version, MojangVersionFile{JavaVersion: map[string]any{"majorVersion": float64(wrong)}}); err == nil || !strings.Contains(err.Error(), "0.17.0v2") {
			t.Fatalf("Minecraft %s принят с неверной Java %d: %v", version, wrong, err)
		}
	}
	for _, outside := range []string{"1.17.1", "1.18.2", "1.19.4", "1.20.1", "1.20.2", "1.20.4", "1.20.5"} {
		if _, ok := expectedJavaMajorForVanilla0170v2(outside); ok {
			t.Fatalf("%s ошибочно отнесён к новым релизам 0.17.0v2", outside)
		}
	}
}

func TestJavaMajorFromVersionEnforces0170v3Grid(t *testing.T) {
	want := map[string]int{"1.21.11": 21, "26.2": 25}
	if len(java21_25Vanilla0170v3Releases) != len(want) {
		t.Fatalf("Список релизов Java 21/25 для 0.17.0v3 содержит %d записей вместо %d", len(java21_25Vanilla0170v3Releases), len(want))
	}
	for version, major := range want {
		expected, ok := expectedJavaMajorForVanilla0170v3(version)
		if !ok || expected != major {
			t.Fatalf("Minecraft %s 0.17.0v3: Java=%d, доступность=%v; ожидалось %d/true", version, expected, ok, major)
		}
		got, err := javaMajorFromVersion(version, MojangVersionFile{JavaVersion: map[string]any{"majorVersion": float64(major)}})
		if err != nil || got != major {
			t.Fatalf("Minecraft %s Java=%d, ошибка=%v, ожидалось %d", version, got, err, major)
		}
		if _, err := javaMajorFromVersion(version, MojangVersionFile{}); err == nil || !strings.Contains(err.Error(), "0.17.0v3") {
			t.Fatalf("Minecraft %s принят без метаданных Java: %v", version, err)
		}
		wrong := 17
		if major == 25 {
			wrong = 21
		}
		if _, err := javaMajorFromVersion(version, MojangVersionFile{JavaVersion: map[string]any{"majorVersion": float64(wrong)}}); err == nil || !strings.Contains(err.Error(), "0.17.0v3") {
			t.Fatalf("Minecraft %s принят с неверной Java %d: %v", version, wrong, err)
		}
	}
	for _, outside := range []string{"1.21.10", "26.1.2", "26.3"} {
		if _, ok := expectedJavaMajorForVanilla0170v3(outside); ok {
			t.Fatalf("%s ошибочно отнесён к новым релизам 0.17.0v3", outside)
		}
	}
}

func TestLegacyVanilla0170v1GridIsExactJava8(t *testing.T) {
	if len(legacyVanilla0170v1Releases) != 53 {
		t.Fatalf("Для старых релизов 0.17.0v1 получено %d записей вместо 53", len(legacyVanilla0170v1Releases))
	}
	for _, minecraftVersion := range legacyVanilla0170v1Releases {
		t.Run(minecraftVersion, func(t *testing.T) {
			if !isLegacyVanilla0170v1Release(minecraftVersion) {
				t.Fatalf("%s отсутствует в точном наборе релизов 0.17.0v1", minecraftVersion)
			}
			got, err := javaMajorFromVersion(minecraftVersion, MojangVersionFile{})
			if err != nil || got != 8 {
				t.Fatalf("Minecraft %s: Java=%d, ошибка=%v; требуется точный резервный выбор Java 8", minecraftVersion, got, err)
			}
			got, err = javaMajorFromVersion(minecraftVersion, MojangVersionFile{JavaVersion: map[string]any{"majorVersion": float64(8)}})
			if err != nil || got != 8 {
				t.Fatalf("Minecraft %s отклонил явно указанную Java 8: версия=%d, ошибка=%v", minecraftVersion, got, err)
			}
			if _, err := javaMajorFromVersion(minecraftVersion, MojangVersionFile{JavaVersion: map[string]any{"majorVersion": float64(17)}}); err == nil {
				t.Fatalf("Minecraft %s принял изменённые метаданные Java 17", minecraftVersion)
			}
		})
	}
	for _, outside := range []string{"1.2.5", "1.3.2", "1.4.7", "1.5.2", "1.6.4", "1.7.10", "1.8.9", "1.9.4", "1.10.2", "1.11.2", "1.12.2", "1.13.2", "1.14.4", "1.15.2", "1.16.5"} {
		if isLegacyVanilla0170v1Release(outside) {
			t.Fatalf("Контрольная версия %s ошибочно классифицирована как новый релиз 0.17.0v1", outside)
		}
	}
}

func TestInstallVanilla0170v1MaterializesLegacyReleaseWithoutJavaVersion(t *testing.T) {
	clientJar := []byte("legacy-1.2.1-client")
	assetIndexBytes := []byte(`{"objects":{}}`)

	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	defer server.Close()
	base := server.URL

	versionDoc := map[string]any{
		"id":        "1.2.1",
		"type":      "release",
		"mainClass": "net.minecraft.client.Minecraft",
		"assets":    "pre-1.6",
		"assetIndex": map[string]any{
			"id": "pre-1.6", "url": base + "/pre-1.6.json", "sha1": sha1hex(assetIndexBytes), "size": len(assetIndexBytes),
		},
		"downloads": map[string]any{
			"client": map[string]any{"url": base + "/client.jar", "sha1": sha1hex(clientJar), "size": len(clientJar)},
		},
		"libraries":          []any{},
		"minecraftArguments": "${auth_player_name} ${auth_session} --gameDir ${game_directory} --assetsDir ${game_assets}",
	}
	versionBytes, _ := json.Marshal(versionDoc)
	manifest := MojangVersionManifest{
		Latest:   map[string]string{"release": "1.2.1"},
		Versions: []MojangManifestVersion{{ID: "1.2.1", Type: "release", URL: base + "/1.2.1.json", SHA1: sha1hex(versionBytes)}},
	}
	manifestBytes, _ := json.Marshal(manifest)

	mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(manifestBytes) })
	mux.HandleFunc("/1.2.1.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(versionBytes) })
	mux.HandleFunc("/client.jar", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(clientJar) })
	mux.HandleFunc("/pre-1.6.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(assetIndexBytes) })

	dir := t.TempDir()
	result, err := installVanilla(context.Background(), vanillaInstallOptions{
		MinecraftVersion: "1.2.1",
		ClientDir:        dir,
		VersionManifest:  base + "/manifest.json",
		AssetBaseURL:     base + "/assets",
		Targets:          []vanillaTarget{currentVanillaTarget()},
		Workers:          2,
		StrictUpstream:   true,
		HTTPClient:       server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.MinecraftVersion != "1.2.1" || result.JavaMajorVersion != 8 {
		t.Fatalf("Неожиданный результат для старого клиента 0.17.0v1: %+v", result)
	}
	for _, rel := range []string{"versions/1.2.1/1.2.1.json", "versions/1.2.1/1.2.1.jar", "assets/indexes/pre-1.6.json"} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("Отсутствует материализованный файл %s: %v", rel, err)
		}
	}
}

func TestInstallVanilla0170v2MaterializesModernJavaTransition(t *testing.T) {
	for _, tc := range []struct {
		version   string
		javaMajor int
	}{{"1.17", 16}, {"1.20.3", 17}} {
		t.Run(tc.version, func(t *testing.T) {
			clientJar := []byte("modern-client-" + tc.version)
			assetIndexBytes := []byte(`{"objects":{}}`)
			mux := http.NewServeMux()
			server := httptest.NewServer(mux)
			defer server.Close()
			base := server.URL
			versionDoc := map[string]any{
				"id": tc.version, "type": "release", "mainClass": "net.minecraft.client.main.Main", "assets": tc.version,
				"assetIndex":  map[string]any{"id": tc.version, "url": base + "/assets.json", "sha1": sha1hex(assetIndexBytes), "size": len(assetIndexBytes)},
				"downloads":   map[string]any{"client": map[string]any{"url": base + "/client.jar", "sha1": sha1hex(clientJar), "size": len(clientJar)}},
				"javaVersion": map[string]any{"majorVersion": tc.javaMajor},
				"arguments": map[string]any{
					"jvm":  []any{"-Djava.library.path=${natives_directory}", "-cp", "${classpath}"},
					"game": []any{"--username", "${auth_player_name}", "--version", "${version_name}", "--assetsDir", "${assets_root}", "--assetIndex", "${assets_index_name}"},
				},
				"libraries": []any{},
			}
			versionBytes, _ := json.Marshal(versionDoc)
			manifest := MojangVersionManifest{Latest: map[string]string{"release": tc.version}, Versions: []MojangManifestVersion{{ID: tc.version, Type: "release", URL: base + "/version.json", SHA1: sha1hex(versionBytes)}}}
			manifestBytes, _ := json.Marshal(manifest)
			mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(manifestBytes) })
			mux.HandleFunc("/version.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(versionBytes) })
			mux.HandleFunc("/client.jar", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(clientJar) })
			mux.HandleFunc("/assets.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(assetIndexBytes) })

			dir := t.TempDir()
			result, err := installVanilla(context.Background(), vanillaInstallOptions{
				MinecraftVersion: tc.version, ClientDir: dir, VersionManifest: base + "/manifest.json", AssetBaseURL: base + "/objects",
				Targets: []vanillaTarget{currentVanillaTarget()}, Workers: 2, StrictUpstream: true, HTTPClient: server.Client(),
			})
			if err != nil {
				t.Fatal(err)
			}
			if result.MinecraftVersion != tc.version || result.JavaMajorVersion != tc.javaMajor || result.Status != "installed-and-verified" {
				t.Fatalf("Неожиданный результат 0.17.0v2: %+v", result)
			}
			for _, rel := range []string{"versions/" + tc.version + "/" + tc.version + ".json", "versions/" + tc.version + "/" + tc.version + ".jar", "assets/indexes/" + tc.version + ".json"} {
				if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel))); err != nil {
					t.Fatalf("Отсутствует материализованный файл %s: %v", rel, err)
				}
			}
		})
	}
}

func TestInstallVanilla0170v3MaterializesJava21And25Releases(t *testing.T) {
	for _, tc := range []struct {
		version   string
		javaMajor int
	}{{"1.21.11", 21}, {"26.2", 25}} {
		t.Run(tc.version, func(t *testing.T) {
			clientJar := []byte("modern-v3-client-" + tc.version)
			assetIndexBytes := []byte(`{"objects":{}}`)
			mux := http.NewServeMux()
			server := httptest.NewServer(mux)
			defer server.Close()
			base := server.URL
			versionDoc := map[string]any{
				"id": tc.version, "type": "release", "mainClass": "net.minecraft.client.main.Main", "assets": tc.version,
				"assetIndex":  map[string]any{"id": tc.version, "url": base + "/assets.json", "sha1": sha1hex(assetIndexBytes), "size": len(assetIndexBytes)},
				"downloads":   map[string]any{"client": map[string]any{"url": base + "/client.jar", "sha1": sha1hex(clientJar), "size": len(clientJar)}},
				"javaVersion": map[string]any{"majorVersion": tc.javaMajor},
				"arguments": map[string]any{
					"jvm":  []any{"-Djava.library.path=${natives_directory}", "-cp", "${classpath}"},
					"game": []any{"--username", "${auth_player_name}", "--version", "${version_name}", "--assetsDir", "${assets_root}", "--assetIndex", "${assets_index_name}"},
				},
				"libraries": []any{},
			}
			versionBytes, _ := json.Marshal(versionDoc)
			manifest := MojangVersionManifest{Latest: map[string]string{"release": tc.version}, Versions: []MojangManifestVersion{{ID: tc.version, Type: "release", URL: base + "/version.json", SHA1: sha1hex(versionBytes)}}}
			manifestBytes, _ := json.Marshal(manifest)
			mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(manifestBytes) })
			mux.HandleFunc("/version.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(versionBytes) })
			mux.HandleFunc("/client.jar", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(clientJar) })
			mux.HandleFunc("/assets.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(assetIndexBytes) })

			dir := t.TempDir()
			result, err := installVanilla(context.Background(), vanillaInstallOptions{
				MinecraftVersion: tc.version, ClientDir: dir, VersionManifest: base + "/manifest.json", AssetBaseURL: base + "/objects",
				Targets: []vanillaTarget{currentVanillaTarget()}, Workers: 2, StrictUpstream: true, HTTPClient: server.Client(),
			})
			if err != nil {
				t.Fatal(err)
			}
			if result.MinecraftVersion != tc.version || result.JavaMajorVersion != tc.javaMajor || result.Status != "installed-and-verified" {
				t.Fatalf("Неожиданный результат 0.17.0v3: %+v", result)
			}
			for _, rel := range []string{"versions/" + tc.version + "/" + tc.version + ".json", "versions/" + tc.version + "/" + tc.version + ".jar", "assets/indexes/" + tc.version + ".json"} {
				if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel))); err != nil {
					t.Fatalf("Отсутствует материализованный файл %s: %v", rel, err)
				}
			}
		})
	}
}

func TestInstallVanillaServer0170v3RejectsWrongJavaBeforeArtifactDownload(t *testing.T) {
	serverJar := []byte("must-not-download-v3-server")
	serverRequested := false
	mux := http.NewServeMux()
	httpServer := httptest.NewServer(mux)
	defer httpServer.Close()

	versionDoc := map[string]any{
		"id": "26.2", "type": "release",
		"downloads":   map[string]any{"server": map[string]any{"url": httpServer.URL + "/server.jar", "sha1": sha1hex(serverJar), "size": len(serverJar)}},
		"javaVersion": map[string]any{"majorVersion": 21},
	}
	versionBytes, _ := json.Marshal(versionDoc)
	manifest := MojangVersionManifest{
		Latest:   map[string]string{"release": "26.2", "snapshot": "26.2"},
		Versions: []MojangManifestVersion{{ID: "26.2", Type: "release", URL: httpServer.URL + "/26.2.json", SHA1: sha1hex(versionBytes)}},
	}
	manifestBytes, _ := json.Marshal(manifest)
	mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(manifestBytes) })
	mux.HandleFunc("/26.2.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(versionBytes) })
	mux.HandleFunc("/server.jar", func(w http.ResponseWriter, r *http.Request) {
		serverRequested = true
		_, _ = w.Write(serverJar)
	})

	_, err := installVanillaServer(context.Background(), "26.2", t.TempDir(), httpServer.URL+"/manifest.json", httpServer.Client())
	if err == nil || !strings.Contains(err.Error(), "0.17.0v3") {
		t.Fatalf("Ожидалось отклонение несоответствующей Java в 0.17.0v3, получено: %v", err)
	}
	if serverRequested {
		t.Fatal("Артефакт сервера 26.2 загружен до проверки метаданных точной версии Java для 0.17.0v3")
	}
}

func TestValidateVanillaLaunchMetadataRejectsNonExecutableProfile(t *testing.T) {
	if err := validateVanillaLaunchMetadata(vanillaVersionMetadata{MojangVersionFile: MojangVersionFile{ID: "1.8.8"}}); err == nil {
		t.Fatal("Приняты устаревшие метаданные без minecraftArguments/arguments.game")
	}
	if err := validateVanillaLaunchMetadata(vanillaVersionMetadata{MojangVersionFile: MojangVersionFile{ID: "1.8.8", MinecraftArgs: "--username ${auth_player_name}"}}); err != nil {
		t.Fatalf("Отклонены аргументы старого клиента minecraftArguments: %v", err)
	}
	if err := validateVanillaLaunchMetadata(vanillaVersionMetadata{MojangVersionFile: MojangVersionFile{ID: "1.16.4", Arguments: MojangArguments{Game: []any{"--username", "${auth_player_name}"}}}}); err != nil {
		t.Fatalf("Отклонены современные аргументы arguments.game: %v", err)
	}
}

func TestJavaMajorFromVersionEnforcesJava21VanillaRange(t *testing.T) {
	versions := []string{
		"1.20.5", "1.20.6", "1.21", "1.21.1", "1.21.2", "1.21.3", "1.21.4",
		"1.21.5", "1.21.6", "1.21.7", "1.21.8", "1.21.9", "1.21.10",
	}
	for _, version := range versions {
		t.Run(version, func(t *testing.T) {
			got, err := javaMajorFromVersion(version, MojangVersionFile{JavaVersion: map[string]any{"majorVersion": float64(21)}})
			if err != nil || got != 21 {
				t.Fatalf("Minecraft %s: Java=%d, ошибка=%v; ожидалась Java 21", version, got, err)
			}
			if _, err := javaMajorFromVersion(version, MojangVersionFile{JavaVersion: map[string]any{"majorVersion": float64(17)}}); err == nil {
				t.Fatalf("Minecraft %s принял Java 17", version)
			}
			if _, err := javaMajorFromVersion(version, MojangVersionFile{}); err == nil {
				t.Fatalf("Minecraft %s принят без javaVersion.majorVersion", version)
			}
		})
	}
	for _, version := range []string{"1.20.4", "1.21.11", "1.22"} {
		if _, enforced := expectedJavaMajorForVanilla0167(version); enforced {
			t.Fatalf("Minecraft %s ошибочно подпадает под политику Java 21 версии 0.16.7", version)
		}
	}
}

func TestJavaMajorFromVersionEnforcesJava25VanillaRange(t *testing.T) {
	versions := []string{"26.1", "26.1.1", "26.1.2", "26.3"}
	for _, version := range versions {
		t.Run(version, func(t *testing.T) {
			got, err := javaMajorFromVersion(version, MojangVersionFile{JavaVersion: map[string]any{"majorVersion": float64(25)}})
			if err != nil || got != 25 {
				t.Fatalf("Minecraft %s: Java=%d, ошибка=%v; ожидалась Java 25", version, got, err)
			}
			if _, err := javaMajorFromVersion(version, MojangVersionFile{JavaVersion: map[string]any{"majorVersion": float64(21)}}); err == nil {
				t.Fatalf("Minecraft %s принял Java 21", version)
			}
			if _, err := javaMajorFromVersion(version, MojangVersionFile{}); err == nil {
				t.Fatalf("Minecraft %s принят без javaVersion.majorVersion", version)
			}
		})
	}
	for _, version := range []string{"1.21.10", "26.2", "26.3.1", "26.4"} {
		if _, enforced := expectedJavaMajorForVanilla0168(version); enforced {
			t.Fatalf("Minecraft %s ошибочно подпадает под политику Java 25 версии 0.16.8", version)
		}
	}
}

func TestInstallVanillaRejectsWrongJavaBeforeArtifactDownload(t *testing.T) {
	clientJar := []byte("must-not-download")
	clientRequested := false
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	defer server.Close()

	versionDoc := map[string]any{
		"id": "1.17.1", "type": "release", "mainClass": "net.minecraft.client.main.Main",
		"downloads":   map[string]any{"client": map[string]any{"url": server.URL + "/client.jar", "sha1": sha1hex(clientJar), "size": len(clientJar)}},
		"javaVersion": map[string]any{"majorVersion": 17},
	}
	versionBytes, _ := json.Marshal(versionDoc)
	manifest := MojangVersionManifest{
		Latest:   map[string]string{"release": "1.17.1", "snapshot": "1.17.1"},
		Versions: []MojangManifestVersion{{ID: "1.17.1", Type: "release", URL: server.URL + "/1.17.1.json", SHA1: sha1hex(versionBytes)}},
	}
	manifestBytes, _ := json.Marshal(manifest)
	mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(manifestBytes) })
	mux.HandleFunc("/1.17.1.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(versionBytes) })
	mux.HandleFunc("/client.jar", func(w http.ResponseWriter, r *http.Request) {
		clientRequested = true
		_, _ = w.Write(clientJar)
	})

	_, err := installVanilla(context.Background(), vanillaInstallOptions{
		MinecraftVersion: "1.17.1",
		ClientDir:        t.TempDir(),
		VersionManifest:  server.URL + "/manifest.json",
		Targets:          []vanillaTarget{currentVanillaTarget()},
		StrictUpstream:   true,
		HTTPClient:       server.Client(),
	})
	if err == nil || !strings.Contains(err.Error(), "Java не соответствует метаданным Mojang") {
		t.Fatalf("Ожидалось отклонение неподходящей версии Java, получено: %v", err)
	}
	if clientRequested {
		t.Fatal("Клиентский артефакт загружен до проверки метаданных версии Java")
	}
}

func TestInstallVanilla0168RejectsWrongJavaBeforeArtifactDownload(t *testing.T) {
	clientJar := []byte("must-not-download-0168")
	clientRequested := false
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	defer server.Close()

	versionDoc := map[string]any{
		"id": "26.3", "type": "release", "mainClass": "net.minecraft.client.main.Main",
		"downloads":   map[string]any{"client": map[string]any{"url": server.URL + "/client.jar", "sha1": sha1hex(clientJar), "size": len(clientJar)}},
		"javaVersion": map[string]any{"majorVersion": 21},
	}
	versionBytes, _ := json.Marshal(versionDoc)
	manifest := MojangVersionManifest{
		Latest:   map[string]string{"release": "26.3", "snapshot": "26.3"},
		Versions: []MojangManifestVersion{{ID: "26.3", Type: "release", URL: server.URL + "/26.3.json", SHA1: sha1hex(versionBytes)}},
	}
	manifestBytes, _ := json.Marshal(manifest)
	mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(manifestBytes) })
	mux.HandleFunc("/26.3.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(versionBytes) })
	mux.HandleFunc("/client.jar", func(w http.ResponseWriter, r *http.Request) {
		clientRequested = true
		_, _ = w.Write(clientJar)
	})

	_, err := installVanilla(context.Background(), vanillaInstallOptions{
		MinecraftVersion: "26.3",
		ClientDir:        t.TempDir(),
		VersionManifest:  server.URL + "/manifest.json",
		Targets:          []vanillaTarget{currentVanillaTarget()},
		StrictUpstream:   true,
		HTTPClient:       server.Client(),
	})
	if err == nil || !strings.Contains(err.Error(), "Java не соответствует метаданным Mojang") {
		t.Fatalf("Ожидалось отклонение неподходящей Java в 0.16.8, получено: %v", err)
	}
	if clientRequested {
		t.Fatal("Клиентский артефакт 26.3 загружен до проверки метаданных точной Java")
	}
}

func TestInstallVanilla0167RejectsWrongJavaBeforeArtifactDownload(t *testing.T) {
	clientJar := []byte("must-not-download-0167")
	clientRequested := false
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	defer server.Close()

	versionDoc := map[string]any{
		"id": "1.21.10", "type": "release", "mainClass": "net.minecraft.client.main.Main",
		"downloads":   map[string]any{"client": map[string]any{"url": server.URL + "/client.jar", "sha1": sha1hex(clientJar), "size": len(clientJar)}},
		"javaVersion": map[string]any{"majorVersion": 17},
	}
	versionBytes, _ := json.Marshal(versionDoc)
	manifest := MojangVersionManifest{
		Latest:   map[string]string{"release": "1.21.10", "snapshot": "1.21.10"},
		Versions: []MojangManifestVersion{{ID: "1.21.10", Type: "release", URL: server.URL + "/1.21.10.json", SHA1: sha1hex(versionBytes)}},
	}
	manifestBytes, _ := json.Marshal(manifest)
	mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(manifestBytes) })
	mux.HandleFunc("/1.21.10.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(versionBytes) })
	mux.HandleFunc("/client.jar", func(w http.ResponseWriter, r *http.Request) {
		clientRequested = true
		_, _ = w.Write(clientJar)
	})

	_, err := installVanilla(context.Background(), vanillaInstallOptions{
		MinecraftVersion: "1.21.10",
		ClientDir:        t.TempDir(),
		VersionManifest:  server.URL + "/manifest.json",
		Targets:          []vanillaTarget{currentVanillaTarget()},
		StrictUpstream:   true,
		HTTPClient:       server.Client(),
	})
	if err == nil || !strings.Contains(err.Error(), "Java не соответствует метаданным Mojang") {
		t.Fatalf("Ожидалось отклонение неподходящей Java в 0.16.7, получено: %v", err)
	}
	if clientRequested {
		t.Fatal("Клиентский артефакт 1.21.10 загружен до проверки метаданных точной Java")
	}
}

func TestVanillaRuleAndNativeClassifierMatchTargetArchitecture(t *testing.T) {
	arm := vanillaTarget{OS: "windows", Arch: "aarch64"}
	x64 := vanillaTarget{OS: "windows", Arch: "x86_64"}

	rules := []map[string]any{{"action": "allow", "os": map[string]any{"name": "windows-arm64", "arch": "aarch64|arm64"}}}
	if !rulesAllowTarget(rules, arm) {
		t.Fatal("Цель Windows ARM64 не соответствует составному правилу Mojang для ОС и архитектуры")
	}
	if rulesAllowTarget(rules, x64) {
		t.Fatal("Для Windows x64 ошибочно применено правило Mojang для ARM64")
	}
	if !libraryArtifactAppliesToTarget("org.lwjgl:lwjgl-glfw:3.4.1:natives-windows-arm64", arm) {
		t.Fatal("Нативный классификатор ARM64 отклонён для Windows ARM64")
	}
	if libraryArtifactAppliesToTarget("org.lwjgl:lwjgl-glfw:3.4.1:natives-windows-arm64", x64) {
		t.Fatal("Нативный классификатор ARM64 попал в сборку Windows x64")
	}
	if !libraryArtifactAppliesToTarget("org.lwjgl:lwjgl-glfw:3.4.1:natives-windows", x64) {
		t.Fatal("Устаревший нативный классификатор Windows отклонён для x64")
	}
	if libraryArtifactAppliesToTarget("org.lwjgl:lwjgl-glfw:3.4.1:natives-windows", arm) {
		t.Fatal("Устаревший классификатор Windows x64 попал в сборку ARM64")
	}
	if !libraryArtifactAppliesToTarget("com.example:plain-library:1.0.0", arm) {
		t.Fatal("Библиотека без нативного кода не должна зависеть от архитектуры")
	}
	if libraryArtifactAppliesToTarget("org.lwjgl:lwjgl-glfw:3.4.1:natives-linux", arm) {
		t.Fatal("Нативный классификатор Linux не должен попадать в Windows")
	}
	if !isClassifiedNativeLibrary("org.lwjgl:lwjgl-glfw:3.4.1:natives-windows-arm64") {
		t.Fatal("Не распознан современный классификатор нативного артефакта")
	}
	if isClassifiedNativeLibrary("org.lwjgl:lwjgl-glfw:3.4.1") {
		t.Fatal("Обычную библиотеку нельзя распаковывать как нативный архив")
	}
}

func TestInstallVanillaServerMaterializesVerifiedMatchingServer(t *testing.T) {
	serverJar := []byte("fake-mojang-server-jar")
	clientJar := []byte("fake-client")
	mux := http.NewServeMux()
	httpServer := httptest.NewServer(mux)
	defer httpServer.Close()
	base := httpServer.URL

	versionDoc := map[string]any{
		"id": "1.20.4", "type": "release", "mainClass": "net.minecraft.client.main.Main",
		"downloads": map[string]any{
			"client": map[string]any{"url": base + "/client.jar", "sha1": sha1hex(clientJar), "size": len(clientJar)},
			"server": map[string]any{"url": base + "/server.jar", "sha1": sha1hex(serverJar), "size": len(serverJar)},
		},
		"javaVersion": map[string]any{"majorVersion": 17},
	}
	versionBytes, _ := json.Marshal(versionDoc)
	manifest := MojangVersionManifest{
		Latest:   map[string]string{"release": "1.20.4"},
		Versions: []MojangManifestVersion{{ID: "1.20.4", Type: "release", URL: base + "/version.json", SHA1: sha1hex(versionBytes)}},
	}
	manifestBytes, _ := json.Marshal(manifest)
	mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(manifestBytes) })
	mux.HandleFunc("/version.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(versionBytes) })
	mux.HandleFunc("/server.jar", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(serverJar) })
	mux.HandleFunc("/client.jar", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(clientJar) })

	dir := t.TempDir()
	result, err := installVanillaServer(context.Background(), "1.20.4", dir, base+"/manifest.json", httpServer.Client())
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "installed-and-verified" || result.MinecraftVersion != "1.20.4" || result.JavaMajorVersion != 17 {
		t.Fatalf("Неожиданный результат сервера: %+v", result)
	}
	got, err := os.ReadFile(filepath.Join(dir, "server.jar"))
	if err != nil || !bytes.Equal(got, serverJar) {
		t.Fatalf("Подходящий серверный JAR отсутствует или повреждён: %v, %q", err, got)
	}
	if result.SHA1 != sha1hex(serverJar) || len(result.SHA256) != 64 || result.Size != int64(len(serverJar)) {
		t.Fatalf("Некорректное подтверждение целостности сервера: %+v", result)
	}
	second, err := installVanillaServer(context.Background(), "1.20.4", dir, base+"/manifest.json", httpServer.Client())
	if err != nil {
		t.Fatal(err)
	}
	if !second.Cached || second.SHA256 != result.SHA256 {
		t.Fatalf("Проверенный кэш сервера не использован повторно: первый=%+v, второй=%+v", result, second)
	}
}

func TestInstallVanillaServerRejectsMissingServerDownload(t *testing.T) {
	versionDoc := map[string]any{
		"id": "test-no-server", "type": "release", "mainClass": "net.minecraft.client.main.Main",
		"downloads":   map[string]any{"client": map[string]any{"url": "https://example.invalid/client.jar", "sha1": strings.Repeat("a", 40), "size": 1}},
		"javaVersion": map[string]any{"majorVersion": 21},
	}
	versionBytes, _ := json.Marshal(versionDoc)
	mux := http.NewServeMux()
	httpServer := httptest.NewServer(mux)
	defer httpServer.Close()
	manifest := MojangVersionManifest{Latest: map[string]string{"release": "test-no-server"}, Versions: []MojangManifestVersion{{ID: "test-no-server", Type: "release", URL: httpServer.URL + "/version.json", SHA1: sha1hex(versionBytes)}}}
	manifestBytes, _ := json.Marshal(manifest)
	mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(manifestBytes) })
	mux.HandleFunc("/version.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(versionBytes) })

	_, err := installVanillaServer(context.Background(), "test-no-server", t.TempDir(), httpServer.URL+"/manifest.json", httpServer.Client())
	if err == nil || !strings.Contains(err.Error(), "downloads.server") {
		t.Fatalf("Отсутствие проверенного серверного артефакта должно блокировать операцию, получено: %v", err)
	}
}

// Minecraft 26.x может не содержать Linux ARM64-классификаторов Mojang, сохраняя
// Java-модули LWJGL. Резервный механизм ни в коем случае не должен брать артефакты x86_64.
func TestLWJGLLinuxARM64Fallback(t *testing.T) {
	arm := vanillaTarget{OS: "linux", Arch: "aarch64"}
	want := "org/lwjgl/lwjgl-sdl/3.4.3/lwjgl-sdl-3.4.3-natives-linux-arm64.jar"
	if got, ok := lwjglLinuxARM64Fallback("org.lwjgl:lwjgl-sdl:3.4.3", arm); !ok || got != want {
		t.Fatalf("Путь SDL для ARM64 = %q, %v; ожидалось %q", got, ok, want)
	}
	core := "org/lwjgl/lwjgl/3.4.1/lwjgl-3.4.1-natives-linux-arm64.jar"
	if got, ok := lwjglLinuxARM64Fallback("org.lwjgl:lwjgl:3.4.1:unsafe", arm); !ok || got != core {
		t.Fatalf("Небезопасное ядро NeoForge ARM64 = %q, %v; ожидалось %q", got, ok, core)
	}
	for _, tc := range []struct {
		name   string
		target vanillaTarget
	}{
		{"org.lwjgl:lwjgl-sdl:3.4.3", vanillaTarget{OS: "linux", Arch: "x86_64"}},
		{"org.lwjgl:lwjgl-sdl:3.4.3", vanillaTarget{OS: "windows", Arch: "aarch64"}},
		{"org.lwjgl:lwjgl-vulkan:3.4.3", arm},
		{"org.lwjgl:lwjgl:3.4.1:malicious", arm},
		{"org.lwjgl:lwjgl-sdl:3.4.3:unsafe", arm},
		{"org.lwjgl:lwjgl-sdl:../../bad", arm},
		{"evil:lwjgl-sdl:3.4.3", arm},
	} {
		if got, ok := lwjglLinuxARM64Fallback(tc.name, tc.target); ok || got != "" {
			t.Fatalf("Неожиданный резервный выбор для %s/%+v: %q", tc.name, tc.target, got)
		}
	}
}

func TestLWJGLNativeRepositoryPreservesMojangVersion(t *testing.T) {
	arm := vanillaTarget{OS: "linux", Arch: "aarch64"}
	for _, tc := range []struct{ name, want string }{
		{"org.lwjgl:lwjgl-freetype:3.4.3-mojang-2.15.0", defaultMojangLibraryBase + "/org/lwjgl/lwjgl-freetype/3.4.3-mojang-2.15.0/lwjgl-freetype-3.4.3-mojang-2.15.0-natives-linux-arm64.jar"},
		{"org.lwjgl:lwjgl-sdl:3.4.3", defaultLWJGLMavenBase + "/org/lwjgl/lwjgl-sdl/3.4.3/lwjgl-sdl-3.4.3-natives-linux-arm64.jar"},
	} {
		rel, ok := lwjglLinuxARM64Fallback(tc.name, arm)
		if !ok || lwjglLinuxARM64NativeURL(tc.name, rel) != tc.want {
			t.Fatalf("Unexpected native artifact URL for %s: %s", tc.name, lwjglLinuxARM64NativeURL(tc.name, rel))
		}
	}
}

type lwjglFixtureTransport func(*http.Request) (*http.Response, error)

func (f lwjglFixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestResolveLWJGLARM64ExactClassifierFallback(t *testing.T) {
	name := "org.lwjgl:lwjgl-freetype:3.4.3-mojang-2.15.0"
	rel, ok := lwjglLinuxARM64Fallback(name, vanillaTarget{OS: "linux", Arch: "aarch64"})
	if !ok {
		t.Fatal("Missing ARM64 candidate")
	}
	checksum := strings.Repeat("a", 40)
	for _, tc := range []struct {
		name                 string
		primary, alternative int
		body                 string
		wantCalls            int
		success              bool
	}{
		{"primary", 200, 404, checksum, 1, true},
		{"alternate", 404, 200, checksum, 2, true},
		{"unavailable", 404, 404, "", 2, false},
		{"invalid-checksum", 200, 200, "not-a-hash", 1, false},
		{"forbidden", 403, 200, checksum, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := []string{}
			client := &http.Client{Transport: lwjglFixtureTransport(func(req *http.Request) (*http.Response, error) {
				calls = append(calls, req.URL.String())
				status := tc.primary
				if strings.Contains(req.URL.Path, "-natives-linux-aarch64.jar.sha1") {
					status = tc.alternative
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(tc.body)), Header: make(http.Header), Request: req}, nil
			})}
			chosen, upstream, sha, err := resolveLWJGLARM64Native(context.Background(), client, name, rel)
			if (err == nil) != tc.success || len(calls) != tc.wantCalls {
				t.Fatalf("err=%v calls=%v", err, calls)
			}
			for _, u := range calls {
				if !strings.HasPrefix(u, defaultMojangLibraryBase+"/") || !strings.Contains(u, "3.4.3-mojang-2.15.0") || strings.Contains(u, "x86") {
					t.Fatalf("unexpected source %s", u)
				}
			}
			if tc.success && (sha != checksum || upstream != lwjglLinuxARM64NativeURL(name, chosen)) {
				t.Fatalf("invalid resolution %s %s %s", chosen, upstream, sha)
			}
			if tc.name == "alternate" && !strings.HasSuffix(chosen, "-natives-linux-aarch64.jar") {
				t.Fatal(chosen)
			}
		})
	}
}

func TestPreferMojangARM64Natives(t *testing.T) {
	java := MojangLibrary{Name: "org.lwjgl:lwjgl:3.4.3"}
	arm := MojangLibrary{Name: "org.lwjgl:lwjgl:3.4.3:natives-linux-arm64"}
	if mojangHasARM64Native(java, []MojangLibrary{java}) {
		t.Fatal("Неожиданный нативный классификатор")
	}
	if !mojangHasARM64Native(java, []MojangLibrary{java, arm}) {
		t.Fatal("Классификатор Mojang ARM64 должен запрещать резервный выбор")
	}
}

func TestLWJGLARM64AliasesAndUnsafeBinding(t *testing.T) {
	java := MojangLibrary{Name: "org.lwjgl:lwjgl:3.4.3:unsafe"}
	arm := MojangLibrary{Name: "org.lwjgl:lwjgl:3.4.3:natives-linux-aarch64"}
	wrong := MojangLibrary{Name: "org.lwjgl:lwjgl:3.4.2:natives-linux-aarch64"}
	if !mojangHasARM64Native(java, []MojangLibrary{arm}) || mojangHasARM64Native(java, []MojangLibrary{wrong}) {
		t.Fatal("Нативный архив должен совпадать с точным модулем и версией")
	}
	for _, suffix := range []string{"arm64", "aarch64", "x64"} {
		name := "libraries/org/lwjgl/lwjgl/3.4.3/lwjgl-3.4.3-natives-linux-" + suffix + ".jar"
		if isLWJGLARM64NativeArchive(name) != (suffix != "x64") {
			t.Fatal(name)
		}
	}
	root := t.TempDir()
	rel := "linux/aarch64/org/lwjgl/liblwjgl.so"
	file := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("verified-native"), 0o644); err != nil {
		t.Fatal(err)
	}
	aliases, err := flattenLWJGLARM64Natives(root, []string{rel})
	if err != nil || len(aliases) != 1 || aliases[0] != "liblwjgl.so" {
		t.Fatalf("%v: %v", aliases, err)
	}
}

func TestFlattenLWJGLARM64Natives(t *testing.T) {
	root := t.TempDir()
	nested := "linux/arm64/org/lwjgl/liblwjgl.so"
	dst := filepath.Join(root, filepath.FromSlash(nested))
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("native-content"), 0o644); err != nil {
		t.Fatal(err)
	}
	aliases, err := flattenLWJGLARM64Natives(root, []string{nested, "META-INF/license.txt", "windows/x64/org/lwjgl/lwjgl.dll"})
	if err != nil {
		t.Fatal(err)
	}
	if len(aliases) != 1 || aliases[0] != "liblwjgl.so" {
		t.Fatalf("Некорректные псевдонимы: %#v", aliases)
	}
	data, err := os.ReadFile(filepath.Join(root, "liblwjgl.so"))
	if err != nil || string(data) != "native-content" {
		t.Fatalf("Некорректный псевдоним: %q / %v", data, err)
	}
	if _, err := flattenLWJGLARM64Natives(root, []string{nested}); err == nil {
		t.Fatal("Конфликт имён должен блокировать операцию")
	}
}

func TestFlattenLWJGLWindowsNativesFromVerifiedClassifier(t *testing.T) {
	for _, tc := range []struct{ arch, sub string }{
		{"x86_64", "x64"},
		{"aarch64", "arm64"},
	} {
		t.Run(tc.arch, func(t *testing.T) {
			root := t.TempDir()
			rel := "windows/" + tc.sub + "/org/lwjgl/lwjgl.dll"
			data := []byte("signed-classifier-content-" + tc.arch)
			archive := filepath.Join(root, "source.jar")
			if err := os.WriteFile(archive, testNamedNativeZip(t, rel, data), 0o644); err != nil {
				t.Fatal(err)
			}
			extracted, err := extractNativeJar(archive, root, nil)
			if err != nil {
				t.Fatal(err)
			}
			aliases, err := flattenLWJGLWindowsNatives(root, extracted, tc.arch)
			if err != nil {
				t.Fatal(err)
			}
			if len(aliases) != 1 || aliases[0] != "lwjgl.dll" {
				t.Fatalf("Неожиданные псевдонимы: %v", aliases)
			}
			flat, err := os.ReadFile(filepath.Join(root, "lwjgl.dll"))
			if err != nil || !bytes.Equal(flat, data) {
				t.Fatalf("Несовпадение содержимого псевдонима: %v", err)
			}
			original, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
			if err != nil || !bytes.Equal(original, flat) {
				t.Fatalf("Несовпадение содержимого классификатора: %v", err)
			}
		})
	}
}

func TestFlattenLWJGLWindowsNativesRejectsCollisionsAndForeignPaths(t *testing.T) {
	root := t.TempDir()
	rel := "windows/x64/org/lwjgl/lwjgl.dll"
	original := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(original), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(original, []byte("verified"), 0o644); err != nil {
		t.Fatal(err)
	}
	aliases, err := flattenLWJGLWindowsNatives(root, []string{"windows/arm64/org/lwjgl/lwjgl.dll"}, "x86_64")
	if err != nil || len(aliases) != 0 {
		t.Fatalf("Чужая архитектура должна игнорироваться: %v, %v", aliases, err)
	}
	aliases, err = flattenLWJGLWindowsNatives(root, []string{"other/path/lwjgl.dll"}, "x86_64")
	if err != nil || len(aliases) != 0 {
		t.Fatalf("Путь сторонней архитектуры должен игнорироваться: %v, %v", aliases, err)
	}
	if err := os.WriteFile(filepath.Join(root, "lwjgl.dll"), []byte("existing"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := flattenLWJGLWindowsNatives(root, []string{rel}, "x86_64"); err == nil || !strings.Contains(err.Error(), "Конфликт имён нативных файлов LWJGL Windows") {
		t.Fatalf("Ожидалось строгое отклонение конфликта нативных файлов, получено: %v", err)
	}
	if _, err := flattenLWJGLWindowsNatives(root, []string{rel}, "unknown"); err == nil {
		t.Fatal("Принята неподдерживаемая архитектура")
	}
}

func TestFlattenLWJGLWindowsNativesRejectsSymlinkSource(t *testing.T) {
	root := t.TempDir()
	rel := "windows/x64/org/lwjgl/lwjgl.dll"
	file := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "outside.dll"), file); err != nil {
		t.Skipf("символическая ссылка недоступна: %v", err)
	}
	if _, err := flattenLWJGLWindowsNatives(root, []string{rel}, "x86_64"); err == nil {
		t.Fatal("Принят нативный исходный файл через символическую ссылку")
	}
}

// A deterministic CDN/repository fixture: URLs retain their real official
// hostnames but no network is used. The production digest is still checked.
type pinnedMavenRecoveryTransport func(*http.Request) (*http.Response, error)

func (f pinnedMavenRecoveryTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestPinnedForgeMavenRecovery(t *testing.T) {
	payload := []byte("exact Maven artifact")
	rel := "org/ow2/asm/asm/9.7.1/asm-9.7.1.jar"
	primary := defaultForgeMavenBase + "/" + rel
	mirror := defaultMavenCentralBase + "/" + rel
	base := vanillaDownloadTask{Path: "libraries/" + rel, URL: primary, Kind: "forge-library", SHA1: sha1hex(payload), Size: int64(len(payload))}
	for _, tc := range []struct {
		name                      string
		change                    func(*vanillaDownloadTask)
		status                    int
		body                      []byte
		wantRecovery, wantSuccess bool
	}{
		{name: "exact pinned mirror", status: http.StatusNotFound, body: payload, wantRecovery: true, wantSuccess: true},
		{name: "wrong bytes are rejected", status: http.StatusNotFound, body: bytes.Repeat([]byte("x"), len(payload)), wantRecovery: true},
		{name: "no recovery after forbidden", status: http.StatusForbidden},
		{name: "no recovery without pin", change: func(task *vanillaDownloadTask) { task.SHA1 = "" }, status: http.StatusNotFound},
		{name: "no recovery for custom origin", change: func(task *vanillaDownloadTask) { task.URL = "https://example.com/" + rel }, status: http.StatusNotFound},
		{name: "no recovery for vanilla", change: func(task *vanillaDownloadTask) { task.Kind = "library" }, status: http.StatusNotFound},
		{name: "no recovery for different coordinate", change: func(task *vanillaDownloadTask) { task.URL = defaultForgeMavenBase + "/other.jar" }, status: http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task := base
			if tc.change != nil {
				tc.change(&task)
			}
			var requested []string
			client := &http.Client{Transport: pinnedMavenRecoveryTransport(func(r *http.Request) (*http.Response, error) {
				requested = append(requested, r.URL.String())
				status, body := tc.status, []byte("missing")
				if r.URL.String() == mirror {
					if r.Header.Get("Cache-Control") != "no-cache, no-store" {
						t.Fatal("mirror request did not bypass stale cache")
					}
					status, body = http.StatusOK, tc.body
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Request: r}, nil
			})}
			root := t.TempDir()
			file, err := downloadVanillaArtifact(context.Background(), client, task, root)
			if (err == nil) != tc.wantSuccess {
				t.Fatalf("unexpected result: %+v, %v", file, err)
			}
			if (len(requested) > 1) != tc.wantRecovery {
				t.Fatalf("unexpected requests: %v", requested)
			}
			if tc.wantRecovery && requested[len(requested)-1] != mirror {
				t.Fatalf("wrong recovery target: %v", requested)
			}
			if tc.wantSuccess {
				got, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(task.Path)))
				if err != nil || !bytes.Equal(got, payload) || file.SHA1 != task.SHA1 {
					t.Fatalf("artifact not published with original pin: %v", err)
				}
			} else if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(task.Path))); !os.IsNotExist(err) {
				t.Fatalf("failed artifact was published: %v", err)
			}
		})
	}
}

func TestPinnedForgeMavenRecoveryTransientPrimary(t *testing.T) {
	payload := []byte("pinned bytes")
	rel := "net/minecraftforge/binarypatcher/1.3.4/binarypatcher-1.3.4.jar"
	task := vanillaDownloadTask{Path: "libraries/" + rel, URL: defaultForgeMavenBase + "/" + rel, Kind: "forge-library", SHA1: sha1hex(payload), Size: int64(len(payload))}
	calls := 0
	client := &http.Client{Transport: pinnedMavenRecoveryTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() != task.URL {
			t.Fatalf("unexpected mirror for transient failure: %s", r.URL)
		}
		status := http.StatusNotFound
		if calls == 2 {
			if r.Header.Get("Cache-Control") != "no-cache, no-store" {
				t.Fatal("retry did not bypass stale cache")
			}
			status = http.StatusOK
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(payload)), ContentLength: int64(len(payload)), Request: r}, nil
	})}
	if _, err := downloadVanillaArtifact(context.Background(), client, task, t.TempDir()); err != nil || calls != 2 {
		t.Fatalf("retry failed: %v; calls=%d", err, calls)
	}
}

func TestVanillaDownloadsCancelledBeforeScheduling(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	client := &http.Client{Transport: pinnedMavenRecoveryTransport(func(r *http.Request) (*http.Response, error) {
		return nil, r.Context().Err()
	})}
	if files, err := runVanillaDownloads(ctx, client, t.TempDir(), []vanillaDownloadTask{{Path: "libraries/test.jar", URL: "https://example.com/test.jar"}}, 1); err == nil || files != nil {
		t.Fatalf("cancelled downloads reported success: %+v %v", files, err)
	}
}

// Regression for the real Quilt 26.3 ARM64 asset download timeout. The worker
// must resume the pinned transfer before canceling the other download workers.
func TestVanillaWorkersRecoverPinnedBodyTransfer(t *testing.T) {
	payload := bytes.Repeat([]byte("verified-asset"), 4096)
	prefix := 1024
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch requests.Add(1) {
		case 1:
			w.Header().Set("Content-Length", fmt.Sprint(len(payload)))
			_, _ = w.Write(payload[:prefix])
		case 2:
			if got := r.Header.Get("Range"); got != fmt.Sprintf("bytes=%d-", prefix) {
				t.Errorf("Range=%q, expected resume", got)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", prefix, len(payload)-1, len(payload)))
			w.Header().Set("Content-Length", fmt.Sprint(len(payload)-prefix))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(payload[prefix:])
		default:
			t.Error("unexpected retry")
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	root := t.TempDir()
	task := vanillaDownloadTask{Path: "assets/objects/aa/asset", Kind: "asset", URL: server.URL + "/asset", SHA1: sha1hex(payload), Size: int64(len(payload))}
	files, err := runVanillaDownloads(context.Background(), server.Client(), root, []vanillaDownloadTask{task}, 2)
	if err != nil || len(files) != 1 || !files[0].Resumed || requests.Load() != 2 {
		t.Fatalf("expected verified resume in worker: files=%+v err=%v requests=%d", files, err, requests.Load())
	}
	got, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(task.Path)))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("published incorrect bytes: %v", err)
	}
}

func TestVanillaWorkersDoNotRetryBadHashOrUnpinnedBody(t *testing.T) {
	for _, scenario := range []string{"bad-hash", "unpinned", "not-found", "cancelled"} {
		t.Run(scenario, func(t *testing.T) {
			var requests atomic.Int32
			payload := []byte("wrong data")
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if scenario == "not-found" {
					http.NotFound(w, r)
					return
				}
				if scenario == "unpinned" {
					w.Header().Set("Content-Length", fmt.Sprint(len(payload)*2))
				}
				_, _ = w.Write(payload)
			}))
			defer server.Close()
			root := t.TempDir()
			task := vanillaDownloadTask{Path: "assets/objects/aa/asset", Kind: "asset", URL: server.URL + "/asset", SHA1: sha1hex([]byte("other data"))}
			if scenario == "unpinned" {
				task.SHA1 = ""
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			want := int32(1)
			if scenario == "cancelled" {
				cancel()
				want = 0
			}
			_, err := runVanillaDownloads(ctx, server.Client(), root, []vanillaDownloadTask{task}, 1)
			if err == nil || requests.Load() != want {
				t.Fatalf("expected fail closed: err=%v requests=%d", err, requests.Load())
			}
			if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(task.Path))); !os.IsNotExist(err) {
				t.Fatalf("unverified file published: %v", err)
			}
		})
	}
}
