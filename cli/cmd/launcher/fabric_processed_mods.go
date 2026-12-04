package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const maxFabricNestedJar = 32 << 20
const fabricProcessedDir = ".fabric/processedMods"

var fabricModID = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,63}$`)
var fabricFilenameUnsafe = regexp.MustCompile(`[^\w.\-+]+`)

// Fabric Loader's ModCandidateImpl.getDefaultFileName (0.20.1) derives the
// cache name from the declared nested JAR's CRC and size. CRC is only a naming
// convention: the verified parent and the extracted bytes are checked by SHA-256.
func fabricProcessedName(id, version string, crc uint32, size uint64) string {
	h := uint64(crc)<<32 | size
	h ^= h >> 33
	h *= 0xff51afd7ed558ccd
	h ^= h >> 33
	h *= 0xc4ceb9fe1a85ec53
	h ^= h >> 33
	name := fmt.Sprintf("%s-%s-%x.jar", id, fabricFilenameUnsafe.ReplaceAllString(version, "_"), h)
	if len(name) > 64 {
		name = name[:32] + name[len(name)-32:]
	}
	return name
}

type fabricNestedMetadata struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Jars    []struct {
		File string `json:"file"`
	} `json:"jars"`
}

func fabricZipEntry(entries []*zip.File, name string, limit uint64) ([]byte, *zip.File, error) {
	var found *zip.File
	for _, entry := range entries {
		if entry.Name != name {
			continue
		}
		if found != nil || !entry.Mode().IsRegular() || entry.UncompressedSize64 == 0 || entry.UncompressedSize64 > limit {
			return nil, nil, fmt.Errorf("Fabric: небезопасный или повторяющийся ресурс %s", name)
		}
		found = entry
	}
	if found == nil {
		return nil, nil, fmt.Errorf("Fabric: отсутствует ресурс %s", name)
	}
	r, err := found.Open()
	if err != nil {
		return nil, nil, err
	}
	defer r.Close()
	raw, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		return nil, nil, err
	}
	if uint64(len(raw)) != found.UncompressedSize64 {
		return nil, nil, fmt.Errorf("Fabric: неверный размер ресурса %s", name)
	}
	return raw, found, nil
}

// Materialize only direct nested mods declared by the exact verified Loader
// JAR, before packaging. Never trust a generated cache merely because Fabric
// would reuse it (Fabric checks the cache file's size, not its SHA-256).
func materializeFabricProcessedMods(root, loaderVersion string, files []vanillaDownloadedFile) error {
	coordinate, err := strictMavenPath("net.fabricmc:fabric-loader:" + loaderVersion)
	if err != nil {
		return err
	}
	rel := "libraries/" + coordinate
	var source *vanillaDownloadedFile
	for i := range files {
		if files[i].Path == rel {
			if source != nil {
				return fmt.Errorf("Fabric: дубликат загрузчика")
			}
			source = &files[i]
		}
	}
	if source == nil {
		return fmt.Errorf("Fabric: отсутствует проверенный JAR загрузчика %s", rel)
	}
	parent, err := secureClientDestination(root, rel)
	if err != nil {
		return err
	}
	info, err := os.Lstat(parent)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 128<<20 || info.Size() != source.Size {
		return fmt.Errorf("Fabric: неверный размер или тип JAR загрузчика")
	}
	raw, err := os.ReadFile(parent)
	if err != nil {
		return err
	}
	if int64(len(raw)) != source.Size || sha256HexBytes(raw) != source.SHA256 {
		return fmt.Errorf("Fabric: изменён JAR загрузчика")
	}
	outer, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return err
	}
	if len(outer.File) > maxCompatibilityNativeEntries {
		return fmt.Errorf("Fabric: слишком много элементов загрузчика")
	}
	meta, _, err := fabricZipEntry(outer.File, "fabric.mod.json", 1<<20)
	if err != nil {
		return err
	}
	var loader fabricNestedMetadata
	if err = json.Unmarshal(meta, &loader); err != nil {
		return err
	}
	if loader.ID != "fabricloader" || loader.Version != loaderVersion || len(loader.Jars) > 32 {
		return fmt.Errorf("Fabric: неверные метаданные загрузчика")
	}
	expected := map[string][]byte{}
	var total int
	for _, jar := range loader.Jars {
		if err := validateVanillaRelativePath(jar.File); err != nil {
			return err
		}
		if !strings.HasPrefix(jar.File, "META-INF/jars/") || !strings.HasSuffix(jar.File, ".jar") {
			return fmt.Errorf("Fabric: неожиданный путь вложенного JAR %s", jar.File)
		}
		content, entry, err := fabricZipEntry(outer.File, jar.File, maxFabricNestedJar)
		if err != nil {
			return err
		}
		total += len(content)
		if total > 64<<20 {
			return fmt.Errorf("Fabric: превышен размер вложенных JAR")
		}
		nested, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
		if err != nil {
			return err
		}
		if len(nested.File) > maxCompatibilityNativeEntries {
			return fmt.Errorf("Fabric: слишком много элементов вложенного JAR")
		}
		metadata, _, err := fabricZipEntry(nested.File, "fabric.mod.json", 1<<20)
		if err != nil {
			return err
		}
		var mod fabricNestedMetadata
		if err = json.Unmarshal(metadata, &mod); err != nil {
			return err
		}
		if !fabricModID.MatchString(mod.ID) || mod.Version == "" || len(mod.Version) > 256 {
			return fmt.Errorf("Fabric: неверная идентичность вложенного мода")
		}
		name := fabricProcessedName(mod.ID, mod.Version, entry.CRC32, entry.UncompressedSize64)
		if _, ok := expected[name]; ok {
			return fmt.Errorf("Fabric: коллизия имени вложенного мода %s", name)
		}
		expected[name] = content
	}
	cache, err := secureClientDestination(root, fabricProcessedDir)
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(cache)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, entry := range entries {
		content, ok := expected[entry.Name()]
		if !ok || !entry.Type().IsRegular() {
			return fmt.Errorf("Fabric: неподтверждённый файл кеша %s", entry.Name())
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Size() != int64(len(content)) {
			return fmt.Errorf("Fabric: неверный размер или тип вложенного JAR %s", entry.Name())
		}
		existing, err := os.ReadFile(filepath.Join(cache, entry.Name()))
		if err != nil {
			return err
		}
		if !bytes.Equal(existing, content) {
			return fmt.Errorf("Fabric: изменён вложенный JAR %s", entry.Name())
		}
		delete(expected, entry.Name())
	}
	if len(expected) == 0 {
		return nil
	}
	if err = os.MkdirAll(cache, 0755); err != nil {
		return err
	}
	for name, content := range expected {
		dest, err := secureClientDestination(root, fabricProcessedDir+"/"+name)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
		if err != nil {
			return err
		}
		_, werr := f.Write(content)
		serr := f.Sync()
		cerr := f.Close()
		for _, e := range []error{werr, serr, cerr} {
			if e != nil {
				_ = os.Remove(dest)
				return e
			}
		}
	}
	return nil
}
