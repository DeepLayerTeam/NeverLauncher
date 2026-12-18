package ru.launcher.bridge.common;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/** Tests loader-origin selection with real JAR bytes; no Minecraft certificate. */
public final class BridgeIntegritySourcePathsTest {
    private static final Class<?> ANCHOR = BridgeIntegritySourcePathsTest.class;
    private static final String ENTRY = ANCHOR.getName().replace('.', '/') + ".class";
    private static void jar(Path path, String entry) throws Exception {
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(path))) {
            zip.putNextEntry(new ZipEntry(entry));
            try (var in = ANCHOR.getResourceAsStream("/" + ENTRY)) {
                if (in == null) throw new AssertionError("missing real class bytes");
                in.transferTo(zip);
            }
            zip.closeEntry();
        }
    }
    private static void equal(String expected, String actual) {
        if (!expected.equals(actual)) throw new AssertionError("Expected " + expected + ", got " + actual);
    }
    public static void main(String[] args) throws Exception {
        Path root = Files.createTempDirectory("bridge-source-paths-");
        Path own = root.resolve("renamed bridge.jar");
        Path other = root.resolve("other.jar");
        try {
            jar(own, ENTRY);
            jar(other, "different.class");
            String expected = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(own)));
            equal(expected, BridgeIntegrity.artifactSha256FromSourcePaths(ANCHOR, List.of(List.of(own))));
            equal("", BridgeIntegrity.artifactSha256FromSourcePaths(ANCHOR, List.of()));
            equal("", BridgeIntegrity.artifactSha256FromSourcePaths(ANCHOR, List.of(List.of(own), List.of(other))));
            equal("", BridgeIntegrity.artifactSha256FromSourcePaths(ANCHOR, List.of(List.of(own, other))));
            equal("", BridgeIntegrity.artifactSha256FromSourcePaths(ANCHOR, List.of(List.of(root))));
            equal("", BridgeIntegrity.artifactSha256FromSourcePaths(ANCHOR, List.of(List.of(other))));
            equal("", BridgeIntegrity.artifactSha256FromSourcePaths(ANCHOR, List.of(List.of(root.resolve("absent.jar")))));
            Files.writeString(own, "invalid JAR");
            equal("", BridgeIntegrity.artifactSha256FromSourcePaths(ANCHOR, List.of(List.of(own))));
            System.out.println("BridgeIntegritySourcePathsTest: 8 checks passed");
        } finally {
            Files.deleteIfExists(own);
            Files.deleteIfExists(other);
            Files.deleteIfExists(root);
        }
    }
}
