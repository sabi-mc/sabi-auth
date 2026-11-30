package dev.sabi.auth;

import java.io.IOException;
import java.io.Reader;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.Locale;
import java.util.Properties;

/** Server side: player name -> public key (base64 X.509), persisted as a properties file. Thread-safe. */
public final class KeyStore {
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

    synchronized SabiAuth.Result check(String name, byte[] publicKey, boolean allowRegister) throws IOException {
        String presented = Base64.getEncoder().encodeToString(publicKey);
        String known = keys.getProperty(id(name));
        if (known != null) return known.equals(presented) ? SabiAuth.Result.OK : SabiAuth.Result.KEY_MISMATCH;
        if (!allowRegister) return SabiAuth.Result.NOT_REGISTERED;
        keys.setProperty(id(name), presented);
        save();
        return SabiAuth.Result.REGISTERED;
    }

    /** Admin: forget a player's key (reinstalled game / lost key); next login registers a new one. */
    public synchronized boolean reset(String name) throws IOException {
        if (keys.remove(id(name)) == null) return false;
        save();
        return true;
    }

    private void save() throws IOException {
        StringWriter w = new StringWriter();
        keys.store(w, "Sabi Auth: player -> Ed25519 public key. Use the admin command to reset, don't hand-edit while running.");
        SabiAuth.writeAtomically(file, w.toString());
    }
}
