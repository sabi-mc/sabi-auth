package dev.sabi.auth;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;

/**
 * Loader-agnostic core of Sabi Auth: Ed25519 challenge-response (JDK built-in crypto, no own crypto).
 * No Minecraft classes here; loader layers only move these bytes over the network.
 *
 * Flow: server sends {@link #newNonce()}, client answers with its public key + {@link #sign},
 * server calls {@link #authenticate}. The player name always comes from the server's own profile.
 */
public final class SabiAuth {
    public static final int NONCE_BYTES = 32;
    private static final byte[] DOMAIN = "sabi-auth/v2\0".getBytes(StandardCharsets.UTF_8);
    private static final SecureRandom RANDOM = new SecureRandom();

    /** NEEDS_LINK: Discord mode and the server doesn't know this key yet: confirm it once with a code in Discord. */
    public enum Result { OK, REGISTERED, NEEDS_LINK, BAD_SIGNATURE, KEY_MISMATCH, BANNED }

    private SabiAuth() {}

    public static byte[] newNonce() {
        byte[] nonce = new byte[NONCE_BYTES];
        RANDOM.nextBytes(nonce);
        return nonce;
    }

    /**
     * Signed bytes = domain tag + name + host + nonce: a signature is useless for another name or protocol, and for
     * another server. host is the address the player typed ({@link #host}); the server checks it is one of its own,
     * so a malicious server a player joins can't relay our challenge and log in as them here.
     */
    static byte[] message(String name, String host, byte[] nonce) {
        byte[] n = name.getBytes(StandardCharsets.UTF_8), h = host.getBytes(StandardCharsets.UTF_8);
        return ByteBuffer.allocate(DOMAIN.length + n.length + 1 + h.length + 1 + nonce.length)
                .put(DOMAIN).put(n).put((byte) 0).put(h).put((byte) 0).put(nonce).array();
    }

    public static byte[] sign(PrivateKey key, String name, String host, byte[] nonce) {
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initSign(key);
            s.update(message(name, host, nonce));
            return s.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Ed25519 unavailable", e);
        }
    }

    /** Never throws on garbage from the network: any malformed input is just a failed check. */
    public static boolean verify(byte[] publicKey, String name, String host, byte[] nonce, byte[] signature) {
        if (nonce.length != NONCE_BYTES) return false;
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initVerify(KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(publicKey)));
            s.update(message(name, host, nonce));
            return s.verify(signature);
        } catch (GeneralSecurityException | RuntimeException e) {
            return false;
        }
    }

    /** "Play.Example.com:25565", "play.example.com." -> "play.example.com"; "[::1]:25565" -> "::1". Same on both sides. */
    public static String host(String address) {
        String a = address.strip().toLowerCase(Locale.ROOT);
        if (a.startsWith("[")) {
            int end = a.indexOf(']');
            a = end < 0 ? a.substring(1) : a.substring(1, end);
        } else if (a.indexOf(':') >= 0 && a.indexOf(':') == a.lastIndexOf(':')) {
            a = a.substring(0, a.indexOf(':'));   // one colon: a port; more: a bare IPv6 address
        }
        return a.endsWith(".") ? a.substring(0, a.length() - 1) : a;
    }

    /** base64url(SHA-256(host)), 43 chars: ends the Discord PKCE verifier so the code is bound to the server too. */
    public static String hostTag(String host) {
        try {
            return Base64.getUrlEncoder().withoutPadding().encodeToString(
                    MessageDigest.getInstance("SHA-256").digest(host.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    /** Server side: proof of key possession first, then the store (TOFU, or a Discord code for unknown keys). */
    public static Result authenticate(KeyStore store, String name, String host, byte[] nonce,
                                      byte[] publicKey, byte[] signature, boolean requireDiscord) throws IOException {
        if (!verify(publicKey, name, host, nonce, signature)) return Result.BAD_SIGNATURE;
        return store.check(name, publicKey, requireDiscord);
    }

    /** Short, stable id of a public key ("ab12:cd34:ef56"), to show people which key is which. */
    public static String fingerprint(byte[] publicKey) {
        try {
            String h = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(publicKey), 0, 6);
            return h.substring(0, 4) + ":" + h.substring(4, 8) + ":" + h.substring(8);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    /** Client side: the player's key pair, created on first use. File = base64 private (PKCS#8) + public (X.509). */
    public static KeyPair loadOrCreateKey(Path file) throws IOException {
        try {
            KeyFactory kf = KeyFactory.getInstance("Ed25519");
            if (Files.exists(file)) {
                List<String> lines = Files.readAllLines(file);
                Base64.Decoder b64 = Base64.getDecoder();
                return new KeyPair(
                        kf.generatePublic(new X509EncodedKeySpec(b64.decode(lines.get(1).trim()))),
                        kf.generatePrivate(new PKCS8EncodedKeySpec(b64.decode(lines.get(0).trim()))));
            }
            KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            Base64.Encoder b64 = Base64.getEncoder();
            writeAtomically(file, b64.encodeToString(pair.getPrivate().getEncoded()) + "\n"
                    + b64.encodeToString(pair.getPublic().getEncoded()) + "\n");
            return pair;
        } catch (GeneralSecurityException | IndexOutOfBoundsException | IllegalArgumentException e) {
            throw new IOException("Corrupted Sabi Auth key file: " + file, e);
        }
    }

    /** Temp file + atomic move: a crash mid-write must not leave a half-written key or store. */
    public static void writeAtomically(Path file, String content) throws IOException {
        Path dir = file.toAbsolutePath().getParent();
        Files.createDirectories(dir);
        Path tmp = Files.createTempFile(dir, file.getFileName().toString(), ".tmp");
        try {
            Files.setPosixFilePermissions(tmp, PosixFilePermissions.fromString("rw-------"));
        } catch (UnsupportedOperationException ignored) {
            // Windows: no POSIX permissions, the user profile folder is private enough
        }
        Files.writeString(tmp, content);
        Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    }
}
