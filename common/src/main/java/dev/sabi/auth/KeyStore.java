package dev.sabi.auth;

import java.io.IOException;
import java.io.Reader;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.TreeMap;

/**
 * Server side: player name -> public key (base64 X.509), persisted as a properties file. Thread-safe.
 * In the same file: "banned.&lt;key&gt;" for banned keys and "pending.&lt;name&gt;" for keys waiting for approval
 * (names can't contain a dot, so no clash).
 */
public final class KeyStore {
    private static final String BANNED = "banned.";
    private static final String PENDING = "pending.";
    private final Path file;
    private final Properties keys = new Properties();

    public KeyStore(Path file) throws IOException {
        this.file = file;
        if (Files.exists(file)) {
            try (Reader r = Files.newBufferedReader(file)) {
                keys.load(r);
            }
        }
    }

    /** Names are case-insensitive, so "Taras" and "taras" can't hold two different keys. */
    private static String id(String name) {
        return name.toLowerCase(Locale.ROOT);
    }

    /**
     * @param requireApproval false: trust on first use (first key registers, another key is refused).
     *                        true: any key that isn't the registered one waits in "pending" for {@link #approve}.
     */
    synchronized SabiAuth.Result check(String name, byte[] publicKey, boolean requireApproval) throws IOException {
        String presented = Base64.getEncoder().encodeToString(publicKey);
        if (keys.containsKey(BANNED + presented)) return SabiAuth.Result.BANNED;
        String known = keys.getProperty(id(name));
        if (presented.equals(known)) return SabiAuth.Result.OK;
        if (requireApproval) {
            if (!presented.equals(keys.setProperty(PENDING + id(name), presented))) save();
            return SabiAuth.Result.PENDING;
        }
        if (known != null) return SabiAuth.Result.KEY_MISMATCH;
        keys.setProperty(id(name), presented);
        save();
        return SabiAuth.Result.REGISTERED;
    }

    /** Pending keys: name -> fingerprint, sorted by name. */
    public synchronized Map<String, String> pending() {
        Map<String, String> out = new TreeMap<>();
        for (String k : keys.stringPropertyNames()) {
            if (k.startsWith(PENDING)) {
                out.put(k.substring(PENDING.length()), SabiAuth.fingerprint(Base64.getDecoder().decode(keys.getProperty(k))));
            }
        }
        return out;
    }

    /**
     * Make the pending key this name's key (replacing an old one).
     * @param fingerprint the key the approver saw; null skips the check. Guards against approving
     *                    a different key that replaced the pending one in the meantime.
     * @return false if nothing is pending for this name or the fingerprint doesn't match
     */
    public synchronized boolean approve(String name, String fingerprint) throws IOException {
        String key = keys.getProperty(PENDING + id(name));
        if (key == null) return false;
        if (fingerprint != null && !SabiAuth.fingerprint(Base64.getDecoder().decode(key)).equals(fingerprint)) return false;
        keys.setProperty(id(name), key);
        keys.remove(PENDING + id(name));
        save();
        return true;
    }

    /** Drop the pending key for this name. @return false if nothing was pending */
    public synchronized boolean deny(String name) throws IOException {
        if (keys.remove(PENDING + id(name)) == null) return false;
        save();
        return true;
    }

    /** Admin: forget a player's key (reinstalled game / lost key); next login registers a new one. */
    public synchronized boolean reset(String name) throws IOException {
        if (keys.remove(id(name)) == null) return false;
        save();
        return true;
    }

    /**
     * Admin: ban the key registered for this name. The name stays bound to the banned key, so the player
     * can't just register a fresh key under it; the key is refused under any other name too.
     * @return false if the name has no key
     */
    public synchronized boolean ban(String name) throws IOException {
        String key = keys.getProperty(id(name));
        if (key == null) return false;
        keys.setProperty(BANNED + key, name);
        save();
        return true;
    }

    /** Admin: lift the ban on the key registered for this name. @return false if it wasn't banned */
    public synchronized boolean unban(String name) throws IOException {
        String key = keys.getProperty(id(name));
        if (key == null || keys.remove(BANNED + key) == null) return false;
        save();
        return true;
    }

    private void save() throws IOException {
        StringWriter w = new StringWriter();
        keys.store(w, "Sabi Auth: player -> Ed25519 public key. Use the admin command to reset, don't hand-edit while running.");
        SabiAuth.writeAtomically(file, w.toString());
    }
}
