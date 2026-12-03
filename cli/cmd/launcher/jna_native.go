package main

import (
	"archive/zip"
	"bytes"
	"debug/elf"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const maxJNANativeBytes = 32 << 20

var jna5Coordinate = regexp.MustCompile(`^libraries/net/java/dev/jna/jna/(5\.[0-9]+\.[0-9]+(?:[-.][A-Za-z0-9]+)*)/jna-[A-Za-z0-9.-]+\.jar$`)

func linuxJNAVersion(relative string) string {
	match := jna5Coordinate.FindStringSubmatch(relative)
	if len(match) != 2 || !strings.HasSuffix(relative, "/jna-"+match[1]+".jar") {
		return ""
	}
	return match[1]
}

// Only the exact architecture resource of the verified upstream JNA 5 jar is
// materialized; other native libraries and all Java classes stay in the jar.
func materializeLinuxJNA(archive, staging, version, arch string) (string, error) {
	if linuxJNAVersion("libraries/net/java/dev/jna/jna/"+version+"/jna-"+version+".jar") != version || version == "" {
		return "", fmt.Errorf("Некорректная версия JNA")
	}
	var prefix string
	var machine elf.Machine
	switch arch {
	case "x86_64":
		prefix, machine = "linux-x86-64", elf.EM_X86_64
	case "aarch64":
		prefix, machine = "linux-aarch64", elf.EM_AARCH64
	default:
		return "", fmt.Errorf("Неподдерживаемая архитектура JNA: %s", arch)
	}
	reader, err := zip.OpenReader(archive)
	if err != nil {
		return "", err
	}
	defer reader.Close()
	if len(reader.File) > maxCompatibilityNativeEntries {
		return "", fmt.Errorf("Слишком много элементов JAR JNA")
	}
	expected := "com/sun/jna/" + prefix + "/libjnidispatch.so"
	var native *zip.File
	for _, entry := range reader.File {
		if entry.Name != expected {
			continue
		}
		if native != nil || !entry.Mode().IsRegular() || entry.UncompressedSize64 == 0 || entry.UncompressedSize64 > uint64(maxJNANativeBytes) {
			return "", fmt.Errorf("Небезопасный или повторяющийся ресурс JNA %s", expected)
		}
		native = entry
	}
	if native == nil {
		return "", fmt.Errorf("Ресурс JNA отсутствует: %s", expected)
	}
	src, err := native.Open()
	if err != nil {
		return "", err
	}
	defer src.Close()
	raw, err := io.ReadAll(io.LimitReader(src, int64(maxJNANativeBytes)+1))
	if err != nil {
		return "", err
	}
	if uint64(len(raw)) != native.UncompressedSize64 {
		return "", fmt.Errorf("Размер ресурса JNA не совпадает")
	}
	binary, err := elf.NewFile(bytes.NewReader(raw))
	if err != nil {
		return "", fmt.Errorf("Некорректный ELF JNA: %w", err)
	}
	defer binary.Close()
	if binary.Machine != machine || binary.Class != elf.ELFCLASS64 || binary.Data != elf.ELFDATA2LSB || binary.Type != elf.ET_DYN {
		return "", fmt.Errorf("Несовпадение архитектуры или типа ELF JNA")
	}
	rel := "jna/" + version + "/libjnidispatch.so"
	dst, err := secureClientDestination(staging, rel)
	if err != nil {
		return "", err
	}
	if err = os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return "", err
	}
	// The surrounding materializer publishes the entire staging tree atomically.
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return "", err
	}
	_, writeErr := out.Write(raw)
	syncErr := out.Sync()
	closeErr := out.Close()
	for _, err := range []error{writeErr, syncErr, closeErr} {
		if err != nil {
			_ = os.Remove(dst)
			return "", err
		}
	}
	return rel, nil
}
