package dev.sabi.auth;

import java.io.IOException;
import java.io.Reader;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.Locale;
import java.util.Properties;

/**
 * Server side: player name -> public key (base64 X.509), persisted as a properties file. Thread-safe.
 * In the same file: "banned.&lt;key&gt;" for banned keys and "discord.&lt;name&gt;" = Discord user id of the
 * name's owner (names can't contain a dot, so no clash).
 */
public final class KeyStore {
    private static final String BANNED = "banned.";
    private static final String DISCORD = "discord.";
    private final Path file;
    private final Properties keys = new Properties();

    /** Outcome of binding a key or a name to a Discord account. */
    public enum Link { OK, OTHER_OWNER, NEEDS_OLD_KEY }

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
     * @param requireDiscord false: trust on first use (first key registers, another key is refused).
     *                       true: any key that isn't the registered one gets NEEDS_LINK and is stored only
     *                       after its owner confirms it in Discord ({@link #enroll}).
     */
    synchronized SabiAuth.Result check(String name, byte[] publicKey, boolean requireDiscord) throws IOException {
        String presented = Base64.getEncoder().encodeToString(publicKey);
        if (keys.containsKey(BANNED + presented)) return SabiAuth.Result.BANNED;
        String known = keys.getProperty(id(name));
        if (presented.equals(known)) return SabiAuth.Result.OK;
        if (requireDiscord) return SabiAuth.Result.NEEDS_LINK;
        if (known != null) return SabiAuth.Result.KEY_MISMATCH;
        keys.setProperty(id(name), presented);
        save();
        return SabiAuth.Result.REGISTERED;
    }

    public synchronized boolean hasKey(String name) {
        return keys.containsKey(id(name));
    }

    /** Discord user id that owns this name, or null. */
    public synchronized String discordOf(String name) {
        return keys.getProperty(DISCORD + id(name));
    }

    /**
     * A new key, confirmed by a code entered in Discord by {@code discordId}: becomes the name's key, and the
     * name becomes that Discord account's. Refused when the name belongs to another Discord account, or when it
     * already has a key but no owner yet (an old player: they must link from the game with their old key, or
     * anyone could take the name over with a fresh key).
     */
    public synchronized Link enroll(String name, byte[] publicKey, String discordId) throws IOException {
        String owner = discordOf(name);
        if (owner != null && !owner.equals(discordId)) return Link.OTHER_OWNER;
        if (owner == null && hasKey(name)) return Link.NEEDS_OLD_KEY;
        keys.setProperty(id(name), Base64.getEncoder().encodeToString(publicKey));
        keys.setProperty(DISCORD + id(name), discordId);
        save();
        return Link.OK;
    }

    /** Link a name to a Discord account; only for a player already in the game with their registered key. */
    public synchronized Link link(String name, String discordId) throws IOException {
        String owner = discordOf(name);
        if (owner != null && !owner.equals(discordId)) return Link.OTHER_OWNER;
        keys.setProperty(DISCORD + id(name), discordId);
        save();
        return Link.OK;
    }

    /** Admin: forget the name's Discord owner. @return false if it had none */
    public synchronized boolean unlink(String name) throws IOException {
        if (keys.remove(DISCORD + id(name)) == null) return false;
        save();
        return true;
    }

    /** Admin: let a key in without Discord (bot down, emergencies). Keeps the Discord owner as is. */
    public synchronized void register(String name, byte[] publicKey) throws IOException {
        keys.setProperty(id(name), Base64.getEncoder().encodeToString(publicKey));
        save();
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
