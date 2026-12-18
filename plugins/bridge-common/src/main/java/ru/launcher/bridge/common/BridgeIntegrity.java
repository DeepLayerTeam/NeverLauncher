package ru.launcher.bridge.common;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.CodeSource;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.List;
import java.util.zip.ZipFile;

public final class BridgeIntegrity {
    private BridgeIntegrity() {}

    public static String artifactSha256(Class<?> anchor) {
        if (anchor == null) return "";
        try {
            CodeSource source = anchor.getProtectionDomain().getCodeSource();
            if (source == null || source.getLocation() == null) return "";
            URI uri = source.getLocation().toURI();
            if (!"file".equalsIgnoreCase(uri.getScheme())) return "";
            return artifactSha256(Path.of(uri));
        } catch (Exception ignored) {
            return "";
        }
    }

    /** Hash the single original, top-level mod JAR identified by the loader.
     * Virtual runtime roots (e.g. Quilt's transformed filesystem) are not JARs.
     * Reject ambiguous or nested origins instead of hashing the containing mod.
     */
    public static String artifactSha256FromSourcePaths(Class<?> anchor, List<List<Path>> origins) {
        if (anchor == null || origins == null || origins.size() != 1) return "";
        List<Path> chain = origins.get(0);
        if (chain == null || chain.size() != 1) return "";
        Path source = chain.get(0);
        if (source == null || source.getFileSystem() != FileSystems.getDefault()) return "";
        try {
            Path path = source.toRealPath();
            if (!Files.isRegularFile(path)) return "";
            // The loader identifies the installed file; also require the actual
            // entrypoint in that file, not just another JAR in the mods directory.
            String entry = anchor.getName().replace('.', '/') + ".class";
            try (ZipFile jar = new ZipFile(path.toFile())) {
                var member = jar.getEntry(entry);
                if (member == null || member.isDirectory()) return "";
            }
            return artifactSha256(path);
        } catch (Exception ignored) {
            return "";
        }
    }

    public static String artifactSha256(Path artifactPath) {
        if (artifactPath == null) return "";
        try {
            Path path = artifactPath.toAbsolutePath().normalize();
            if (!Files.isRegularFile(path)) return "";
            return sha256(path);
        } catch (Exception ignored) {
            return "";
        }
    }

    public static String sha256(Path path) throws IOException {
        final MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("Недоступно: SHA-256", impossible);
        }
        try (InputStream in = Files.newInputStream(path)) {
            byte[] buffer = new byte[128 * 1024];
            int read;
            while ((read = in.read(buffer)) >= 0) {
                if (read > 0) digest.update(buffer, 0, read);
            }
        }
        return hex(digest.digest());
    }

    public static boolean isSha256(String value) {
        if (value == null || value.length() != 64) return false;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    }

    private static String hex(byte[] value) {
        char[] out = new char[value.length * 2];
        char[] alphabet = "0123456789abcdef".toCharArray();
        for (int i = 0; i < value.length; i++) {
            int b = value[i] & 0xff;
            out[i * 2] = alphabet[b >>> 4];
            out[i * 2 + 1] = alphabet[b & 0x0f];
        }
        return new String(out);
    }
}
