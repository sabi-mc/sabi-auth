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
 * In the same file: "banned.&lt;key&gt;" for banned keys, "bannedDiscord.&lt;id&gt;" for banned Discord accounts,
 * "discord.&lt;name&gt;" = Discord user id of the name's owner and "checked.&lt;name&gt;" = day (since 1970) Discord
 * last vouched for it (names can't contain a dot, so no clash).
 */
public final class KeyStore {
    private static final String BANNED = "banned.";
    private static final String DISCORD = "discord.";
    private static final String BANNED_DISCORD = "bannedDiscord.";
    private static final String CHECKED = "checked.";
    private final Path file;
    private final Properties keys = new Properties();

    /** Outcome of binding a key or a name to a Discord account. */
    public enum Link { OK, OTHER_OWNER, NEEDS_OLD_KEY, BANNED }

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
        String owner = discordOf(name);
        if (owner != null && keys.containsKey(BANNED_DISCORD + owner)) return SabiAuth.Result.BANNED;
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
        if (keys.containsKey(BANNED_DISCORD + discordId)) return Link.BANNED;
        if (owner != null && !owner.equals(discordId)) return Link.OTHER_OWNER;
        if (owner == null && hasKey(name)) return Link.NEEDS_OLD_KEY;
        keys.setProperty(id(name), Base64.getEncoder().encodeToString(publicKey));
        keys.setProperty(DISCORD + id(name), discordId);
        keys.setProperty(CHECKED + id(name), Long.toString(today()));
        save();
        return Link.OK;
    }

    /** Link a name to a Discord account; only for a player already in the game with their registered key. */
    public synchronized Link link(String name, String discordId) throws IOException {
        String owner = discordOf(name);
        if (keys.containsKey(BANNED_DISCORD + discordId)) return Link.BANNED;
        if (owner != null && !owner.equals(discordId)) return Link.OTHER_OWNER;
        keys.setProperty(DISCORD + id(name), discordId);
        keys.setProperty(CHECKED + id(name), Long.toString(today()));
        save();
        return Link.OK;
    }

    /** Days since Discord last vouched for the name (enroll or link); Long.MAX_VALUE if never recorded. */
    public synchronized long daysSinceCheck(String name) {
        try {
            return today() - Long.parseLong(keys.getProperty(CHECKED + id(name), ""));
        } catch (NumberFormatException e) {
            return Long.MAX_VALUE;
        }
    }

    private static long today() { return System.currentTimeMillis() / 86_400_000L; }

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
     * Admin: ban the key registered for this name and its Discord owner. The name stays bound to the banned key,
     * so the player can't just register a fresh key under it; the key is refused under any other name too, and
     * the Discord account can't vouch for another name (nor log in under its other names).
     * @return false if the name has neither key nor owner
     */
    public synchronized boolean ban(String name) throws IOException {
        String key = keys.getProperty(id(name)), owner = discordOf(name);
        if (key == null && owner == null) return false;
        if (key != null) keys.setProperty(BANNED + key, name);
        if (owner != null) keys.setProperty(BANNED_DISCORD + owner, name);
        save();
        return true;
    }

    /** Admin: lift the bans on the name's key and its Discord owner. @return false if neither was banned */
    public synchronized boolean unban(String name) throws IOException {
        String key = keys.getProperty(id(name)), owner = discordOf(name);
        boolean was = key != null && keys.remove(BANNED + key) != null;
        was |= owner != null && keys.remove(BANNED_DISCORD + owner) != null;
        if (was) save();
        return was;
    }

    private void save() throws IOException {
        StringWriter w = new StringWriter();
        keys.store(w, "Sabi Auth: player -> Ed25519 public key. Use the admin command to reset, don't hand-edit while running.");
        SabiAuth.writeAtomically(file, w.toString());
    }
}
