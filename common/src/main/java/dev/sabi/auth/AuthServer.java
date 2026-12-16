package dev.sabi.auth;

import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;
import com.google.gson.JsonElement;
import com.google.gson.JsonParser;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Server side of Sabi Auth, the same on every loader and Minecraft version: login checks, the Discord hold, codes,
 * config and the admin commands' logic. A loader layer moves packets and implements {@link Connection}; all calls
 * come on the server thread.
 * <p>
 * Every login is an Ed25519 challenge-response. Discord mode (requireDiscord=true): a key the server doesn't know
 * is never trusted on its own; the player waits on the connect screen until Discord confirms it. With Discord
 * OAuth2 the client opens Discord's authorize page itself: one click, none when authorized before. Without it,
 * a one-time code for the optional Sabi bot (/link, which calls /sabiauth redeem) or an admin's approve.
 */
public final class AuthServer {
    public static final Logger LOG = LoggerFactory.getLogger("sabiauth");
    public static String needMod() {
        return Lang.t("This server needs the Sabi Auth mod, version 0.5 or newer.",
                "На цьому сервері потрібен мод Sabi Auth 0.5 або новіший.");
    }

    /** One player's connection while it logs in. Implementations must be equal for the same connection. */
    public interface Connection {
        String name();                 // from the server's own login, never from the client
        String ip();
        boolean canWait();             // client has the Waiting channel
        boolean canDiscordLogin();     // client can do the one-click Discord login
        void waiting(String text);     // shown on the connect screen
        void discordLogin(String clientId, String redirect, String state);
        void pass();                   // login checked: let them in
        void kick(String text);
    }

    /** Settings /sabiauth config may change, with what a valid value looks like (they come in over RCON). */
    public static final Map<String, String> SETTINGS = Map.of(
            "requireDiscord", "true|false",
            // the Sabi Discord bot runs for this server: players are also told about its /link
            "discordBot", "true|false",
            "language", "en|uk",
            // days between Discord membership re-checks of a linked player on join; 0: never
            "discordRecheckDays", "\\d{1,3}",
            // unknown keys that may wait on the connect screen at once (anti-spam); 2 per IP whatever this is
            "maxWaiting", "\\d{1,3}",
            "discordGuildId", "\\d{15,21}",
            // "default": the shared "Sabi" app and its redirect
            "discordClientId", "default|\\d{15,21}",
            "discordRedirect", "default|http://127\\.0\\.0\\.1:\\d{4,5}/[A-Za-z0-9/_-]*",
            // "default": empty, no address check
            "serverAddresses", "default|[A-Za-z0-9.:\\[\\]-]{1,253}(,[A-Za-z0-9.:\\[\\]-]{1,253}){0,15}");

    /**
     * A one-time code. With a connection: a key waiting on the connect screen (old: the name's own key, waiting
     * only to link Discord). Without: an in-game link code for the bot.
     */
    private record Code(String name, byte[] key, Connection conn, String ip, long deadline, String state, String host, boolean old) {}

    static final long HOLD_MS = 5 * 60_000L, LINK_MS = 10 * 60_000L;
    // Anti-spam: unknown keys hold connections, so cap them (maxWaiting). Players with a known key aren't capped:
    // they're bounded by the names registered, and a flood of fake keys mustn't lock them out of their re-check.
    static final int MAX_HELD_PER_IP = 2;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final KeyStore store;
    private final Path configDir;
    /** Nonce per connection in the challenge: one answer each, removed on answer or disconnect. */
    private final Map<Connection, byte[]> nonces = new ConcurrentHashMap<>();
    /** Code -> what it confirms. Codes live in memory only: nothing is written until someone redeems one. */
    private final Map<String, Code> codes = new ConcurrentHashMap<>();
    // Re-read by /sabiauth config at runtime: volatile.
    private volatile boolean requireDiscord;
    private volatile boolean bot;                         // the Sabi bot serves /link for this server
    private volatile int recheckDays;                     // 0: a linked player's Discord membership isn't re-checked
    private volatile int maxHeld;                         // unknown keys waiting at once
    private volatile DiscordOAuth discord;               // null: no one-click login, codes only
    private volatile Set<String> addresses = Set.of();   // empty: any address (no relay protection)
    /** Addresses players with known keys came in through lately: a hint for filling in serverAddresses. */
    private final Set<String> seen = Collections.synchronizedSet(new LinkedHashSet<>());

    public AuthServer(Path configDir) throws IOException {
        this.configDir = configDir;
        store = new KeyStore(configDir.resolve("keys.properties"));
        reloadConfig();
        if (requireDiscord) LOG.info("Sabi Auth: Discord mode, one-click login {}", discord != null ? "on" : "off (codes only)");
    }

    // ---------------------------------------------------------------- login

    /** A connection reached the auth step: returns the nonce to send it. */
    public byte[] begin(Connection c) {
        byte[] nonce = SabiAuth.newNonce();
        nonces.put(c, nonce);
        return nonce;
    }

    public void onDisconnect(Connection c) {
        nonces.remove(c);
        codes.values().removeIf(code -> c.equals(code.conn()));
    }

    /** Call every tick: drops expired codes and turns away whoever waited too long. */
    public void tick() {
        long now = System.currentTimeMillis();
        codes.values().removeIf(c -> {
            if (c.deadline() > now) return false;
            if (c.conn() != null) c.conn().kick(Lang.t("Time's up (5 min): the login wasn't confirmed in Discord.\nJoin again to try once more.",
                    "Час вийшов (5 хв): вхід не підтвердили в Discord.\nЗайди ще раз, щоб спробувати знову."));
            return true;
        });
    }

    /** The client's answer: public key, the address it typed, and the signature over both. */
    public void onResponse(Connection c, byte[] publicKey, String typedHost, byte[] signature) {
        byte[] nonce = nonces.remove(c);   // one answer per challenge: no replays
        String name = c.name();
        String host = SabiAuth.host(typedHost);
        Set<String> addresses = this.addresses;
        if (!addresses.isEmpty() && !addresses.contains(host)) {
            LOG.warn("Sabi Auth: {} signed in for address '{}', not this server's {}: refused (relayed by another server?)",
                    name, host, addresses);
            String direct = addresses.iterator().next();
            c.kick(Lang.t("This login was signed for \"" + host + "\", not for this server.\nConnect directly: " + direct,
                    "Вхід підписано для адреси «" + host + "», а не для цього сервера.\nПідключайся напряму: " + direct));
            return;
        }
        SabiAuth.Result result;
        try {
            result = nonce == null ? SabiAuth.Result.BAD_SIGNATURE
                    : SabiAuth.authenticate(store, name, host, nonce, publicKey, signature, requireDiscord);
        } catch (IOException e) {
            LOG.error("Sabi Auth: can't save key store", e);
            c.kick(serverError());
            return;
        }
        LOG.info("Sabi Auth: {} -> {} via {}", name, result, host);
        if (addresses.isEmpty() && (result == SabiAuth.Result.OK || result == SabiAuth.Result.REGISTERED)) learnAddress(host);
        if (result == SabiAuth.Result.OK) synchronized (seen) {
            seen.remove(host);
            seen.add(host);
            if (seen.size() > 5) seen.remove(seen.iterator().next());
        }
        switch (result) {
            case OK -> {
                // An old player (key, no Discord yet): link once in the browser. A linked one: every recheckDays, Discord
                // confirms they're still on the server. A client that can't, joins as before.
                String owner = store.discordOf(name);
                boolean stale = owner != null && recheckDays > 0 && store.daysSinceCheck(name) >= recheckDays;
                if (requireDiscord && discord != null && c.canDiscordLogin() && (owner == null || stale)) {
                    hold(c, name, host, publicKey, true);
                } else c.pass();
            }
            case REGISTERED -> c.pass();
            case NEEDS_LINK -> hold(c, name, host, publicKey, false);
            case KEY_MISMATCH -> c.kick(Lang.t("This name is registered with another key. Reinstalled the game? Ask an admin to reset your key.",
                    "Цей нік зареєстровано з іншим ключем. Перевстановив гру? Попроси адміна скинути ключ."));
            case BAD_SIGNATURE -> c.kick(Lang.t("Sabi Auth: bad signature.", "Sabi Auth: неправильний підпис."));
            case BANNED -> c.kick(banned());
        }
    }

    /**
     * Keep the connection open on the connect screen until Discord confirms it: a new key (old=false), or an old
     * player's own key linking Discord once (old=true).
     */
    private void hold(Connection c, String name, String host, byte[] key, boolean old) {
        if (!old && store.hasKey(name) && store.discordOf(name) == null) {
            // An old player with a new key: Discord can't prove it's them (anyone could be holding this key).
            c.kick(oldKeyFirst(name));
            return;
        }
        if (!c.canWait()) {
            c.kick(Lang.t("Update Sabi Auth: this server needs the version with Discord confirmation.",
                    "Онови мод Sabi Auth: потрібна версія з підтвердженням через Discord."));
            return;
        }
        // Whoever waits first keeps their place: a second login under the same name must not knock them out.
        if (heldBy(name) != null) {
            c.kick(Lang.t("Someone with this name is already waiting for Discord confirmation.\n"
                    + "If that's you, close the old game window or wait a few minutes.",
                    "З цим ніком уже хтось чекає підтвердження в Discord.\n"
                    + "Якщо це ти, закрий старе вікно гри або зачекай кілька хвилин."));
            return;
        }
        String ip = c.ip();
        long fromIp = codes.values().stream().filter(x -> x.conn() != null && !x.old() && ip.equals(x.ip())).count();
        long held = codes.values().stream().filter(x -> x.conn() != null && !x.old()).count();
        if (!old && (held >= maxHeld || fromIp >= MAX_HELD_PER_IP)) {
            c.kick(Lang.t("Too many logins are waiting for confirmation. Try again in a few minutes.",
                    "Забагато входів чекають підтвердження. Спробуй за кілька хвилин."));
            return;
        }
        DiscordOAuth discord = this.discord;
        boolean adminOnly = adminOnly(name, old);
        boolean oneClick = discord != null && c.canDiscordLogin() && !adminOnly;
        String state = oneClick ? newState() : null;
        String code = newCode(new Code(name, key, c, ip, System.currentTimeMillis() + HOLD_MS, state, host, old));
        if (oneClick) {
            c.waiting((!old ? Lang.t("Confirm the login in your browser (Discord)", "Підтверди вхід у браузері (Discord)")
                    : store.discordOf(name) == null ? Lang.t("Link your name to Discord in your browser (once)", "Прив'яжи нік до Discord у браузері (один раз)")
                    : Lang.t("Checking in your browser that you're still on the Discord server", "Перевіряю в браузері, чи ти ще на Discord-сервері"))
                    + orBot(code));
            c.discordLogin(discord.clientId, discord.redirect, state);
        } else if (adminOnly) {
            c.waiting(Lang.t("This name is a server operator's: its first login needs an admin. ",
                    "Цей нік належить оператору сервера: перший вхід має пустити адмін. ") + askAdmin(name));
        } else if (bot) {
            c.waiting(Lang.t("Code: " + code + "  ·  message the Sabi bot in Discord: /link " + code,
                    "Код: " + code + "  ·  напиши боту Sabi в Discord: /link " + code));
        } else {
            c.waiting(askAdmin(name));
        }
    }

    /**
     * One-click login: the client caught Discord's redirect; swap the code off-thread, finish on
     * {@code serverThread} (the server's main thread).
     */
    public void onDiscordCode(Connection c, String state, String authCode, String verifier, Executor serverThread) {
        DiscordOAuth discord = this.discord;   // one config for the whole exchange, even if reloaded meanwhile
        if (discord == null || !authCode.matches("[A-Za-z0-9]{1,128}") || !verifier.matches("[A-Za-z0-9._~-]{43,128}")) return;
        Map.Entry<String, Code> held = null;
        for (Map.Entry<String, Code> e : codes.entrySet()) {
            Code x = e.getValue();
            if (c.equals(x.conn()) && x.state() != null && MessageDigest.isEqual(
                    x.state().getBytes(StandardCharsets.UTF_8), state.getBytes(StandardCharsets.UTF_8))) held = e;
        }
        if (held == null) return;   // timed out, already confirmed, or not ours
        String code = held.getKey();
        Code x = held.getValue();
        // The client ends its PKCE verifier with a hash of the address it typed, and Discord checks the verifier
        // against what the client sent at authorize: a login made for another server can't be passed on here.
        if (!verifier.endsWith("." + SabiAuth.hostTag(x.host()))) {
            codes.remove(code, x);
            LOG.warn("Sabi Auth: Discord login for {} was made for another address than '{}': refused (relayed?)", x.name(), x.host());
            c.kick(Lang.t("This Discord login was made for another server.", "Вхід через Discord зроблено для іншого сервера."));
            return;
        }
        discord.memberId(authCode, verifier).whenComplete((id, err) -> serverThread.execute(() -> {
            if (codes.get(code) != x) return;   // gone meanwhile (timeout, /link, disconnect)
            if (err != null) {
                Throwable cause = err instanceof CompletionException && err.getCause() != null ? err.getCause() : err;
                if (cause instanceof DiscordOAuth.NotMember) {
                    codes.remove(code, x);
                    LOG.info("Sabi Auth: {} authorized with Discord but isn't on the server", x.name());
                    c.kick(Lang.t("You're not on our Discord server.\nJoin it (ask your friends for an invite) and connect again.",
                            "Тебе немає на нашому Discord-сервері.\nЗайди туди (попроси запрошення в друзів) і підключайся ще раз."));
                } else if (x.old() && codes.remove(code, x)) {
                    // Their own key already checked out: Discord being down mustn't lock an old player out.
                    LOG.warn("Sabi Auth: Discord link for {} failed: {}; let in unlinked", x.name(), cause.toString());
                    c.pass();
                } else {
                    LOG.warn("Sabi Auth: Discord login for {} failed: {}", x.name(), cause.toString());
                    c.waiting(bot ? Lang.t("Discord didn't answer. Message the Sabi bot: /link " + code,
                            "Discord не відповів. Напиши боту Sabi: /link " + code)
                            : Lang.t("Discord didn't answer. Join again later, or ", "Discord не відповів. Зайди пізніше або ")
                            + askAdmin(x.name()));
                }
                return;
            }
            String result;
            try {
                result = confirm(code, x, id);
            } catch (IOException e) {
                LOG.error("Sabi Auth: can't save key store", e);
                c.kick(serverError());
                return;
            }
            LOG.info("Sabi Auth: Discord login by {} -> {}", id, result);
            if (result.startsWith("ERR banned")) {
                codes.remove(code, x);
                c.kick(banned());
            } else if (result.startsWith("ERR other-owner")) {
                codes.remove(code, x);
                c.kick(Lang.t("This name is linked to another Discord account.", "Цей нік прив'язаний до іншого Discord-акаунта."));
            } else if (result.startsWith("ERR")) {
                codes.remove(code, x);
                c.kick(oldKeyFirst(x.name()));
            }
        }));
    }

    /**
     * A player is in the game. An old player (key, no Discord owner yet) gets a link code to show in chat: only they
     * can see it, because only they got in with that key. Null: nothing to link.
     */
    public String linkCode(String name) {
        if (!requireDiscord || !bot || store.discordOf(name) != null) return null;
        return newCode(new Code(name, null, null, null, System.currentTimeMillis() + LINK_MS, null, null, false));
    }

    // ---------------------------------------------------------------- commands

    public boolean reset(String name) throws IOException { return store.reset(name); }
    public boolean ban(String name) throws IOException { return store.ban(name); }
    public boolean unban(String name) throws IOException { return store.unban(name); }
    public boolean unlink(String name) throws IOException { return store.unlink(name); }

    /** Admin override (bot down, emergencies): let a waiting player in, registering their key, no Discord. */
    public boolean approve(String name) throws IOException {
        Map.Entry<String, Code> held = heldBy(name);
        if (held == null || codes.remove(held.getKey()) == null) return false;
        store.register(held.getValue().name(), held.getValue().key());
        held.getValue().conn().pass();
        return true;
    }

    public boolean deny(String name) {
        Map.Entry<String, Code> held = heldBy(name);
        if (held == null || codes.remove(held.getKey()) == null) return false;
        held.getValue().conn().kick(Lang.t("An admin turned the login away.", "Вхід відхилено адміном."));
        return true;
    }

    /** "Pending: name=code; ..." on one line: RCON glues separate feedback messages together. */
    public String pending() {
        StringBuilder text = new StringBuilder("Pending:");
        new TreeMap<>(codes).forEach((code, c) -> {
            if (c.conn() != null) text.append(' ').append(c.name()).append('=').append(code).append(';');
        });
        return text.toString();
    }

    /**
     * The bot's /link: "OK joined|linked &lt;name&gt;" or "ERR &lt;reason&gt; [name]".
     * A code is spent only when it works, so the right person can still use it after someone else's wrong try;
     * guessing is held back by the bot's attempt limit and 1-in-a-million odds.
     */
    public String redeem(String code, String discordId) {
        Code c = code.matches("\\d{6}") && discordId.matches("\\d{15,21}") ? codes.get(code) : null;
        String result;
        try {
            result = c == null ? "ERR bad-code" : confirm(code, c, discordId);
        } catch (IOException e) {
            LOG.error("Sabi Auth: can't save key store", e);
            result = "ERR server";
        }
        LOG.info("Sabi Auth: redeem by discord {} -> {}", discordId, result);
        return result;
    }

    /** Discord account {@code discordId} vouches for code {@code code}. */
    private String confirm(String code, Code c, String discordId) throws IOException {
        if (c.conn() != null && adminOnly(c.name(), c.old())) return "ERR admin-only " + c.name();
        KeyStore.Link link = c.conn() != null && !c.old() ? store.enroll(c.name(), c.key(), discordId) : store.link(c.name(), discordId);
        if (link == KeyStore.Link.OK && codes.remove(code, c)) {
            if (c.conn() != null) c.conn().pass();
            return (c.conn() != null ? "OK joined " : "OK linked ") + c.name();
        }
        return "ERR " + switch (link) {
            case BANNED -> "banned ";
            case OTHER_OWNER -> "other-owner ";
            default -> "old-key ";
        } + c.name();
    }

    /** "Config: requireDiscord=…; discordClientId=…; …; serverAddresses=…; seenAddresses=…;" (empty = default). */
    public String config() throws IOException {
        Properties cfg = loadConfig(configDir.resolve("config.properties"));
        return "Config: requireDiscord=" + requireDiscord
                + "; discordBot=" + bot
                + "; discordRecheckDays=" + recheckDays
                + "; maxWaiting=" + maxHeld
                + "; language=" + Lang.t("en", "uk")
                + "; discordClientId=" + cfg.getProperty("discordClientId", "").trim()
                + "; discordGuildId=" + cfg.getProperty("discordGuildId", "").trim()
                + "; discordRedirect=" + cfg.getProperty("discordRedirect", "").trim()
                + "; oneClick=" + (discord != null ? "on" : "off")
                + "; serverAddresses=" + String.join(",", addresses)
                + "; seenAddresses=" + String.join(",", List.copyOf(seen)) + ";";
    }

    /** Saves and applies at once. Throws IllegalArgumentException with a message for an unknown key or bad value. */
    public String setConfig(String key, String value, String who) throws IOException {
        String pattern = SETTINGS.get(key);
        value = value.strip();
        if (pattern == null) throw new IllegalArgumentException("Unknown setting " + key);
        if (!value.matches(pattern)) throw new IllegalArgumentException("Bad value for " + key);
        setProperty(configDir.resolve("config.properties"), key, value.equals("default") ? "" : value);
        reloadConfig();
        LOG.info("Sabi Auth: config {} changed by {}", key, who);
        return config();
    }

    // ---------------------------------------------------------------- internals

    /** Also the kick for a player banned while online. */
    public static String banned() { return Lang.t("You're banned on this server (Sabi Auth).", "Тебе забанено на цьому сервері (Sabi Auth)."); }

    /**
     * A name in ops.json that no Discord account owns yet: whoever reaches Discord first must not take an
     * operator's name (offline-mode op rights follow the name), so only an admin's approve lets it in.
     */
    private boolean adminOnly(String name, boolean old) {
        if (old || store.discordOf(name) != null) return false;
        Path ops = configDir.toAbsolutePath().getParent().getParent().resolve("ops.json");   // <server>/config/sabiauth
        try (Reader r = Files.newBufferedReader(ops)) {
            for (JsonElement op : JsonParser.parseReader(r).getAsJsonArray()) {
                if (name.equalsIgnoreCase(op.getAsJsonObject().get("name").getAsString())) return true;
            }
        } catch (IOException | RuntimeException e) {
            // no ops.json, or unreadable: nobody is an op
        }
        return false;
    }

    /**
     * No serverAddresses yet: the first public address a player gets in through becomes it, so another server
     * can't relay logins here (trust on first use, like keys). Local addresses (LAN, Tailscale, localhost) aren't
     * learned: the owner testing at home mustn't lock everyone else out.
     */
    private void learnAddress(String host) {
        if (isLocal(host)) return;
        try {
            setProperty(configDir.resolve("config.properties"), "serverAddresses", host);
            reloadConfig();
            LOG.warn("Sabi Auth: serverAddresses set to '{}' (the first address players joined through). Logins signed "
                    + "for other addresses are refused now; add yours: /sabiauth config serverAddresses {},<other>", host, host);
        } catch (IOException e) {
            LOG.error("Sabi Auth: can't save serverAddresses", e);
        }
    }

    /** localhost, names without a dot, and private, loopback, link-local or CGNAT (Tailscale) IP literals. */
    static boolean isLocal(String host) {
        if (!host.contains(".") && !host.contains(":")) return true;
        if (host.endsWith(".local") || host.endsWith(".lan") || host.endsWith(".home.arpa") || host.endsWith(".ts.net")) return true;
        if (host.contains(":")) return host.equals("::1") || host.startsWith("fe80:") || host.startsWith("fc") || host.startsWith("fd");
        String[] p = host.split("\\.");
        if (p.length != 4 || !host.matches("[0-9.]+")) return false;   // a domain name
        int a = Integer.parseInt(p[0]), b = Integer.parseInt(p[1]);
        return a == 10 || a == 127 || a == 0 || (a == 192 && b == 168) || (a == 172 && b >= 16 && b <= 31)
                || (a == 169 && b == 254) || (a == 100 && b >= 64 && b <= 127);
    }

    /** " · or message the Sabi bot: /link CODE" when the bot runs for this server. */
    private String orBot(String code) {
        return bot ? Lang.t("  ·  or message the Sabi bot: /link " + code, "  ·  або напиши боту Sabi: /link " + code) : "";
    }

    private static String askAdmin(String name) {
        return Lang.t("ask an admin to let you in: /sabiauth approve " + name, "попроси адміна пустити: /sabiauth approve " + name);
    }

    /** An old player (key, no Discord) came with a new key: only their old key may link the name. */
    private static String oldKeyFirst(String name) {
        return Lang.t("This name already has a key but isn't linked to Discord yet.\n"
                + "Join once from your old game (same PC): it will link Discord.\n"
                + "Lost the key? Ask an admin to reset it (/sabiauth reset " + name + ").",
                "Цей нік уже має ключ, але ще не прив'язаний до Discord.\n"
                + "Зайди один раз зі своєї старої гри (того ж ПК): вона прив'яже Discord.\n"
                + "Загубив ключ? Попроси адміна скинути його (/sabiauth reset " + name + ").");
    }

    private static String serverError() { return Lang.t("Sabi Auth: server error, tell an admin.", "Sabi Auth: помилка сервера, напиши адміну."); }

    /** Chat line for an old player who still has to link Discord: before, the bot command, after. */
    public static String[] linkMessage(String code) {
        return new String[] {
                Lang.t("Link your name to Discord: message the bot ", "Прив'яжи нік до Discord: напиши боту "),
                "/link " + code,
                Lang.t(" (the code is valid for 10 min)", " (код діє 10 хв)")};
    }

    /** Vanilla would kick the player in the game; the newcomer with the same name is refused instead. */
    public static String nameInGame() {
        return Lang.t("This name is already in the game.\nIf it's you and the game just crashed, wait 30 seconds and join again.",
                "Цей нік уже в грі.\nЯкщо це ти й гра щойно вилетіла, зачекай 30 секунд і зайди знову.");
    }

    private void reloadConfig() throws IOException {
        Properties cfg = loadConfig(configDir.resolve("config.properties"));
        boolean require = Boolean.parseBoolean(cfg.getProperty("requireDiscord"));
        bot = Boolean.parseBoolean(cfg.getProperty("discordBot", "").trim());
        String days = cfg.getProperty("discordRecheckDays", "").trim();
        recheckDays = days.matches("\\d{1,3}") ? Integer.parseInt(days) : 7;
        String max = cfg.getProperty("maxWaiting", "").trim();
        maxHeld = max.matches("\\d{1,3}") ? Integer.parseInt(max) : 20;
        Lang.set(cfg.getProperty("language", "en").trim());
        discord = require ? DiscordOAuth.load(cfg) : null;
        Set<String> a = new LinkedHashSet<>();
        for (String s : cfg.getProperty("serverAddresses", "").split(",")) if (!SabiAuth.host(s).isEmpty()) a.add(SabiAuth.host(s));
        addresses = Set.copyOf(a);
        requireDiscord = require;
    }

    private Map.Entry<String, Code> heldBy(String name) {
        for (Map.Entry<String, Code> e : codes.entrySet()) {
            if (e.getValue().conn() != null && e.getValue().name().equalsIgnoreCase(name)) return e;
        }
        return null;
    }

    /** Six digits, unique among live codes. */
    private String newCode(Code what) {
        while (true) {
            String code = String.format("%06d", RANDOM.nextInt(1_000_000));
            if (codes.putIfAbsent(code, what) == null) return code;
        }
    }

    /** OAuth2 state: ties Discord's redirect to this one waiting connection. */
    private static String newState() {
        byte[] b = new byte[24];
        RANDOM.nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    /** Replaces the key's line in place (comments and order stay), or appends it. */
    private static void setProperty(Path file, String key, String value) throws IOException {
        loadConfig(file);   // creates it with defaults if missing
        List<String> lines = new ArrayList<>(Files.readAllLines(file));
        boolean found = false;
        for (int i = 0; i < lines.size(); i++) {
            if (lines.get(i).matches("\\s*" + key + "\\s*[=:].*")) {
                lines.set(i, key + "=" + value);
                found = true;
            }
        }
        if (!found) lines.add(key + "=" + value);
        SabiAuth.writeAtomically(file, String.join("\n", lines) + "\n");
    }

    /** Reads the config, creating it with defaults on first start so admins can find the switch. */
    private static Properties loadConfig(Path file) throws IOException {
        if (!Files.exists(file)) {
            Files.createDirectories(file.getParent());
            Files.writeString(file, """
                    # Sabi Auth
                    # false: the first key a name logs in with is registered (trust on first use).
                    # true:  a key the server doesn't know waits on the connect screen with a code; entering the
                    #        code in Discord (Sabi bot: /link <code>) registers it and binds the name to that account.
                    requireDiscord=false
                    # true: the Sabi Discord bot runs for this server, so players are also told about its /link.
                    discordBot=false
                    # With requireDiscord=true: every this many days a linked player's join checks in the browser
                    # (no click) that they're still on your Discord server. 0 = never.
                    discordRecheckDays=7
                    # New keys that may wait for Discord on the connect screen at once (2 per IP at most).
                    # Players whose key the server knows never count. Raise it if a crowd joins for the first time.
                    maxWaiting=20
                    # Language of what players see (kick reasons, the connect screen, chat): en or uk.
                    language=en
                    # With requireDiscord=true: log in with Discord in one click (OAuth2 with PKCE, no secrets).
                    # discordGuildId: your Discord server (right click -> Copy Server ID); its members may play.
                    # discordClientId: empty = the shared "Sabi" app. Your own app instead: its id, and add the
                    #   redirect (default http://127.0.0.1:53134/sabiauth) in Developer Portal -> OAuth2 -> Redirects.
                    # Set with /sabiauth config <setting> <value> (console, RCON, Sabi Panel), no restart needed.
                    discordGuildId=
                    discordClientId=
                    discordRedirect=
                    # Addresses players connect with (domain or IP, comma-separated; port not needed), e.g.
                    # play.example.com,203.0.113.7. Logins signed for any other address are refused: another server
                    # can't pass a player's login on to this one. Empty: the first public address a player joins
                    # through is written here (LAN, localhost and Tailscale addresses aren't). /sabiauth config shows
                    # the addresses players actually used as seenAddresses.
                    serverAddresses=
                    """);
        }
        Properties p = new Properties();
        try (Reader r = Files.newBufferedReader(file)) {
            p.load(r);
        }
        return p;
    }
}
