package dev.sabi.auth.fabric;

import com.mojang.brigadier.arguments.StringArgumentType;
import com.mojang.brigadier.builder.LiteralArgumentBuilder;
import com.mojang.brigadier.context.CommandContext;
import dev.sabi.auth.KeyStore;
import dev.sabi.auth.SabiAuth;
import java.io.IOException;
import java.io.Reader;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.TreeMap;
import java.util.concurrent.CompletionException;
import java.util.WeakHashMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import net.fabricmc.api.ModInitializer;
import net.fabricmc.fabric.api.command.v2.CommandRegistrationCallback;
import net.fabricmc.fabric.api.event.lifecycle.v1.ServerTickEvents;
import net.fabricmc.fabric.api.networking.v1.PayloadTypeRegistry;
import net.fabricmc.fabric.api.networking.v1.ServerConfigurationConnectionEvents;
import net.fabricmc.fabric.api.networking.v1.ServerConfigurationNetworking;
import net.fabricmc.fabric.api.networking.v1.ServerPlayConnectionEvents;
import net.fabricmc.loader.api.FabricLoader;
import net.minecraft.ChatFormatting;
import net.minecraft.commands.CommandSourceStack;
import net.minecraft.commands.Commands;
import net.minecraft.commands.SharedSuggestionProvider;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.chat.Component;
import net.minecraft.network.codec.ByteBufCodecs;
import net.minecraft.network.codec.StreamCodec;
import net.minecraft.network.protocol.Packet;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.resources.Identifier;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.server.network.ConfigurationTask;
import net.minecraft.server.network.ServerConfigurationPacketListenerImpl;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Server side. Every login is an Ed25519 challenge-response, run as a configuration task: the player is held
 * in the configuration phase (before entering the world) until the signed challenge checks out.
 * <p>
 * Discord mode (requireDiscord=true): a key the server doesn't know yet is never trusted on its own. The player
 * waits on the connect screen with a one-time code; entering it in Discord (the bot calls /sabiauth redeem)
 * registers that key and binds the name to that Discord account, and the player gets in right away.
 * With Discord OAuth2 configured the client also opens Discord's authorize page itself: one click (none at all
 * when the player has authorized before) and the same thing happens without typing the code.
 */
public final class SabiAuthFabric implements ModInitializer {
    static final Logger LOG = LoggerFactory.getLogger("sabiauth");

    // Channels are versioned: a client from before the address binding (0.4) has no challenge_v2 and is told to update.

    /** Server -> client: random nonce to sign. */
    public record Challenge(byte[] nonce) implements CustomPacketPayload {
        public static final Type<Challenge> TYPE = new Type<>(Identifier.fromNamespaceAndPath("sabiauth", "challenge_v2"));
        public static final StreamCodec<FriendlyByteBuf, Challenge> CODEC =
                StreamCodec.composite(ByteBufCodecs.byteArray(64), Challenge::nonce, Challenge::new);
        @Override public Type<Challenge> type() { return TYPE; }
    }

    /**
     * Client -> server: public key (X.509), the server address the player typed, and the signature over both.
     * Size-capped: this is untrusted input.
     */
    public record Response(byte[] publicKey, String host, byte[] signature) implements CustomPacketPayload {
        public static final Type<Response> TYPE = new Type<>(Identifier.fromNamespaceAndPath("sabiauth", "response_v2"));
        public static final StreamCodec<FriendlyByteBuf, Response> CODEC = StreamCodec.composite(
                ByteBufCodecs.byteArray(256), Response::publicKey,
                ByteBufCodecs.stringUtf8(255), Response::host,
                ByteBufCodecs.byteArray(256), Response::signature,
                Response::new);
        @Override public Type<Response> type() { return TYPE; }
    }

    /** Server -> client: shown on the connect screen while the player waits (the Discord code). */
    public record Waiting(String message) implements CustomPacketPayload {
        public static final Type<Waiting> TYPE = new Type<>(Identifier.fromNamespaceAndPath("sabiauth", "waiting"));
        public static final StreamCodec<FriendlyByteBuf, Waiting> CODEC =
                StreamCodec.composite(ByteBufCodecs.stringUtf8(256), Waiting::message, Waiting::new);
        @Override public Type<Waiting> type() { return TYPE; }
    }

    /** Server -> client: log in with Discord. The client builds the URL itself, so the host is always discord.com. */
    public record DiscordLogin(String clientId, String redirectUri, String state) implements CustomPacketPayload {
        public static final Type<DiscordLogin> TYPE = new Type<>(Identifier.fromNamespaceAndPath("sabiauth", "discord_login"));
        public static final StreamCodec<FriendlyByteBuf, DiscordLogin> CODEC = StreamCodec.composite(
                ByteBufCodecs.stringUtf8(32), DiscordLogin::clientId,
                ByteBufCodecs.stringUtf8(128), DiscordLogin::redirectUri,
                ByteBufCodecs.stringUtf8(64), DiscordLogin::state,
                DiscordLogin::new);
        @Override public Type<DiscordLogin> type() { return TYPE; }
    }

    /**
     * Client -> server: the authorization code Discord redirected to the client's 127.0.0.1, plus the PKCE verifier
     * the client made for it (stands in for a client secret). Untrusted, capped.
     */
    public record DiscordCode(String state, String code, String verifier) implements CustomPacketPayload {
        public static final Type<DiscordCode> TYPE = new Type<>(Identifier.fromNamespaceAndPath("sabiauth", "discord_code"));
        public static final StreamCodec<FriendlyByteBuf, DiscordCode> CODEC = StreamCodec.composite(
                ByteBufCodecs.stringUtf8(64), DiscordCode::state,
                ByteBufCodecs.stringUtf8(128), DiscordCode::code,
                ByteBufCodecs.stringUtf8(128), DiscordCode::verifier,
                DiscordCode::new);
        @Override public Type<DiscordCode> type() { return TYPE; }
    }

    record AuthTask(byte[] nonce) implements ConfigurationTask {
        static final Type TYPE = new Type("sabiauth:auth");
        @Override public void start(Consumer<Packet<?>> sender) {
            sender.accept(ServerConfigurationNetworking.createS2CPacket(new Challenge(nonce)));
        }
        @Override public Type type() { return TYPE; }
    }

    /**
     * A one-time code. With a handler: a new key waiting on the connect screen (state: its Discord OAuth2 state).
     * Without: an in-game link code.
     */
    record Code(String name, byte[] key, ServerConfigurationPacketListenerImpl handler, String ip, long deadline,
                String state, String host) {}

    static final long HOLD_MS = 5 * 60_000L, LINK_MS = 10 * 60_000L;
    // Anti-spam: unknown keys hold connections, so cap them (players with a known key never wait).
    static final int MAX_HELD = 20, MAX_HELD_PER_IP = 2;
    static final SecureRandom RANDOM = new SecureRandom();

    /** Nonce per connection in the challenge; weak keys so dropped connections don't leak. */
    private static final Map<ServerConfigurationPacketListenerImpl, byte[]> NONCES =
            Collections.synchronizedMap(new WeakHashMap<>());
    /** Code -> what it confirms. Codes live in memory only: nothing is written until someone redeems one. */
    private static final Map<String, Code> CODES = new ConcurrentHashMap<>();

    private KeyStore store;
    private Path configDir;
    // Re-read by /sabiauth config at runtime, read from the server and Netty threads: volatile.
    private volatile boolean requireDiscord;
    private volatile DiscordOAuth discord;   // null: no one-click login, codes only
    private volatile Set<String> addresses = Set.of();   // empty: any address (no relay protection)
    /** Addresses players with known keys came in through lately: a hint for filling in serverAddresses. */
    private final Set<String> seen = Collections.synchronizedSet(new LinkedHashSet<>());

    /** Settings /sabiauth config may change, with what a valid value looks like (they come in over RCON). */
    static final Map<String, String> SETTINGS = Map.of(
            "requireDiscord", "true|false",
            "discordGuildId", "\\d{15,21}",
            // "default": the shared "Sabi" app and its redirect
            "discordClientId", "default|\\d{15,21}",
            "discordRedirect", "default|http://127\\.0\\.0\\.1:\\d{4,5}/[A-Za-z0-9/_-]*",
            // "default": empty, no address check
            "serverAddresses", "default|[A-Za-z0-9.:\\[\\]-]{1,253}(,[A-Za-z0-9.:\\[\\]-]{1,253}){0,15}");

    @Override
    public void onInitialize() {
        PayloadTypeRegistry.configurationS2C().register(Challenge.TYPE, Challenge.CODEC);
        PayloadTypeRegistry.configurationS2C().register(Waiting.TYPE, Waiting.CODEC);
        PayloadTypeRegistry.configurationC2S().register(Response.TYPE, Response.CODEC);
        PayloadTypeRegistry.configurationS2C().register(DiscordLogin.TYPE, DiscordLogin.CODEC);
        PayloadTypeRegistry.configurationC2S().register(DiscordCode.TYPE, DiscordCode.CODEC);

        // Also runs on clients: the integrated server (singleplayer/LAN) authenticates the same way.
        configDir = FabricLoader.getInstance().getConfigDir().resolve("sabiauth");
        try {
            store = new KeyStore(configDir.resolve("keys.properties"));
            reloadConfig();
        } catch (IOException e) {
            throw new UncheckedIOException("Sabi Auth: can't read config or key store", e);
        }

        ServerConfigurationConnectionEvents.CONFIGURE.register((handler, server) -> {
            if (!ServerConfigurationNetworking.canSend(handler, Challenge.TYPE)) {
                handler.disconnect(Component.literal("На цьому сервері потрібен мод Sabi Auth 0.5 або новіший."));
                return;
            }
            byte[] nonce = SabiAuth.newNonce();
            NONCES.put(handler, nonce);
            handler.addTask(new AuthTask(nonce));
        });
        ServerConfigurationConnectionEvents.DISCONNECT.register((handler, server) ->
                CODES.values().removeIf(c -> c.handler() == handler));
        ServerTickEvents.END_SERVER_TICK.register(server -> {
            long now = System.currentTimeMillis();
            CODES.values().removeIf(c -> {
                if (c.deadline() > now) return false;
                if (c.handler() != null) c.handler().disconnect(Component.literal(
                        "Час вийшов (5 хв): код не ввели в Discord.\nЗайди ще раз, щоб отримати новий код."));
                return true;
            });
        });

        // An old player (key, no Discord owner yet) gets a link code in chat: only they can see it, because only
        // they got in with that key.
        ServerPlayConnectionEvents.JOIN.register((handler, sender, server) -> {
            ServerPlayer player = handler.getPlayer();
            String name = player.getGameProfile().name();
            if (!requireDiscord || store.discordOf(name) != null) return;
            String code = newCode(new Code(name, null, null, null, System.currentTimeMillis() + LINK_MS, null, null));
            player.sendSystemMessage(Component.literal("Прив'яжи нік до Discord: напиши боту ")
                    .append(Component.literal("/link " + code).withStyle(ChatFormatting.GOLD, ChatFormatting.BOLD))
                    .append(Component.literal(" (код діє 10 хв)")));
        });

        CommandRegistrationCallback.EVENT.register((dispatcher, registryAccess, environment) -> dispatcher.register(
                Commands.literal("sabiauth").requires(Commands.hasPermission(Commands.LEVEL_ADMINS))
                        .then(playerAction("reset", store::reset, false, "Key of %s reset.", "%s has no registered key."))
                        .then(playerAction("ban", store::ban, true, "Key of %s banned.", "%s has no registered key."))
                        .then(playerAction("unban", store::unban, false, "Key of %s unbanned.", "Key of %s is not banned."))
                        .then(playerAction("unlink", store::unlink, false, "%s unlinked from Discord.", "%s is not linked."))
                        .then(playerAction("approve", this::approve, false, "%s let in without Discord.", "%s is not waiting."))
                        .then(playerAction("deny", SabiAuthFabric::deny, false, "%s turned away.", "%s is not waiting."))
                        // /sabiauth config: one status line; /sabiauth config <setting> <value>: save and apply now
                        .then(Commands.literal("config").executes(this::showConfig)
                                .then(Commands.argument("setting", StringArgumentType.word())
                                        .suggests((ctx, b) -> SharedSuggestionProvider.suggest(SETTINGS.keySet(), b))
                                        .then(Commands.argument("value", StringArgumentType.greedyString()).executes(this::setConfig))))
                        .then(Commands.literal("pending").executes(ctx -> {
                            // One line: RCON glues separate feedback messages together.
                            StringBuilder text = new StringBuilder("Pending:");
                            new TreeMap<>(CODES).forEach((code, c) -> {
                                if (c.handler() != null) text.append(' ').append(c.name()).append('=').append(code).append(';');
                            });
                            ctx.getSource().sendSuccess(() -> Component.literal(text.toString()), false);
                            return 1;
                        }))
                        // Used by the Discord bot: /sabiauth redeem <code> <discord user id>
                        .then(Commands.literal("redeem").then(Commands.argument("code", StringArgumentType.word())
                                .then(Commands.argument("discord", StringArgumentType.word()).executes(this::redeem))))));

        // Receivers run on the Netty thread; config tasks belong to the server thread.
        ServerConfigurationNetworking.registerGlobalReceiver(Response.TYPE, (payload, context) ->
                context.server().execute(() -> handleResponse(context.networkHandler(), payload)));
        ServerConfigurationNetworking.registerGlobalReceiver(DiscordCode.TYPE, (payload, context) ->
                context.server().execute(() -> onDiscordCode(context.server(), context.networkHandler(), payload)));
        if (requireDiscord) LOG.info("Sabi Auth: Discord mode, one-click login {}", discord != null ? "on" : "off (codes only)");
    }

    /** (Re)reads config.properties; at startup and after /sabiauth config. */
    private void reloadConfig() throws IOException {
        Properties cfg = loadConfig(configDir.resolve("config.properties"));
        boolean require = Boolean.parseBoolean(cfg.getProperty("requireDiscord"));
        discord = require ? DiscordOAuth.load(cfg) : null;
        Set<String> a = new LinkedHashSet<>();
        for (String s : cfg.getProperty("serverAddresses", "").split(",")) if (!SabiAuth.host(s).isEmpty()) a.add(SabiAuth.host(s));
        addresses = Set.copyOf(a);
        requireDiscord = require;
    }

    /** "Config: requireDiscord=…; discordClientId=…; discordGuildId=…; discordRedirect=…; oneClick=on|off;" (empty = default). */
    private int showConfig(CommandContext<CommandSourceStack> ctx) {
        Properties cfg;
        try {
            cfg = loadConfig(configDir.resolve("config.properties"));
        } catch (IOException e) {
            ctx.getSource().sendFailure(Component.literal("Can't read config: " + e.getMessage()));
            return 0;
        }
        String text = "Config: requireDiscord=" + requireDiscord
                + "; discordClientId=" + cfg.getProperty("discordClientId", "").trim()
                + "; discordGuildId=" + cfg.getProperty("discordGuildId", "").trim()
                + "; discordRedirect=" + cfg.getProperty("discordRedirect", "").trim()
                + "; oneClick=" + (discord != null ? "on" : "off")
                + "; serverAddresses=" + String.join(",", addresses)
                + "; seenAddresses=" + String.join(",", List.copyOf(seen)) + ";";
        ctx.getSource().sendSuccess(() -> Component.literal(text), false);
        return 1;
    }

    private int setConfig(CommandContext<CommandSourceStack> ctx) {
        String key = StringArgumentType.getString(ctx, "setting");
        String value = StringArgumentType.getString(ctx, "value").strip();
        CommandSourceStack source = ctx.getSource();
        String pattern = SETTINGS.get(key);
        if (pattern == null || !value.matches(pattern)) {
            source.sendFailure(Component.literal(pattern == null ? "Unknown setting " + key : "Bad value for " + key));
            return 0;
        }
        try {
            setProperty(configDir.resolve("config.properties"), key, value.equals("default") ? "" : value);
            reloadConfig();
        } catch (IOException e) {
            LOG.error("Sabi Auth: can't save config", e);
            source.sendFailure(Component.literal("Can't save config, see the server log."));
            return 0;
        }
        LOG.info("Sabi Auth: config {} changed by {}", key, source.getTextName());
        return showConfig(ctx);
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
                    # can't pass a player's login on to this one. Empty = not checked. /sabiauth config shows the
                    # addresses players actually used as seenAddresses.
                    serverAddresses=
                    """);
        }
        Properties p = new Properties();
        try (Reader r = Files.newBufferedReader(file)) {
            p.load(r);
        }
        return p;
    }

    /** Six digits, unique among live codes. */
    private static String newCode(Code what) {
        while (true) {
            String code = String.format("%06d", RANDOM.nextInt(1_000_000));
            if (CODES.putIfAbsent(code, what) == null) return code;
        }
    }

    private static Map.Entry<String, Code> heldBy(String name) {
        for (Map.Entry<String, Code> e : CODES.entrySet()) {
            if (e.getValue().handler() != null && e.getValue().name().equalsIgnoreCase(name)) return e;
        }
        return null;
    }

    // ---------------------------------------------------------------- commands

    interface NameAction { boolean run(String name) throws IOException; }

    /** /sabiauth &lt;action&gt; &lt;player&gt;: works for offline players too, online names are suggested. */
    private LiteralArgumentBuilder<CommandSourceStack> playerAction(String action, NameAction op, boolean kick,
                                                                    String done, String nothing) {
        return Commands.literal(action).then(Commands.argument("player", StringArgumentType.word())
                .suggests((ctx, builder) -> SharedSuggestionProvider.suggest(ctx.getSource().getServer().getPlayerNames(), builder))
                .executes(ctx -> {
                    String name = StringArgumentType.getString(ctx, "player");
                    CommandSourceStack source = ctx.getSource();
                    try {
                        if (!op.run(name)) {
                            source.sendFailure(Component.literal(nothing.formatted(name)));
                            return 0;
                        }
                    } catch (IOException e) {
                        LOG.error("Sabi Auth: can't save key store", e);
                        source.sendFailure(Component.literal("Can't save the key store, see the server log."));
                        return 0;
                    }
                    LOG.info("Sabi Auth: {} {} by {}", action, name, source.getTextName());
                    ServerPlayer online = source.getServer().getPlayerList().getPlayerByName(name);
                    if (kick && online != null) online.connection.disconnect(Component.literal("Твій ключ Sabi Auth забанено."));
                    source.sendSuccess(() -> Component.literal(done.formatted(name)), true);
                    return 1;
                }));
    }

    /** Admin override (bot down, emergencies): let a waiting player in, registering their key, no Discord. */
    private boolean approve(String name) throws IOException {
        Map.Entry<String, Code> held = heldBy(name);
        if (held == null || CODES.remove(held.getKey()) == null) return false;
        store.register(held.getValue().name(), held.getValue().key());
        held.getValue().handler().completeTask(AuthTask.TYPE);
        return true;
    }

    private static boolean deny(String name) {
        Map.Entry<String, Code> held = heldBy(name);
        if (held == null || CODES.remove(held.getKey()) == null) return false;
        held.getValue().handler().disconnect(Component.literal("Вхід відхилено адміном."));
        return true;
    }

    /**
     * The bot's /link: one line back, "OK joined|linked &lt;name&gt;" or "ERR &lt;reason&gt; [name]".
     * A code is spent only when it works, so the right person can still use it after someone else's wrong try;
     * guessing is held back by the bot's attempt limit and 1-in-a-million odds.
     */
    private int redeem(CommandContext<CommandSourceStack> ctx) {
        String code = StringArgumentType.getString(ctx, "code");
        String discord = StringArgumentType.getString(ctx, "discord");
        CommandSourceStack source = ctx.getSource();
        Code c = code.matches("\\d{6}") && discord.matches("\\d{15,21}") ? CODES.get(code) : null;
        String result;
        try {
            result = c == null ? "ERR bad-code" : confirm(code, c, discord);
        } catch (IOException e) {
            LOG.error("Sabi Auth: can't save key store", e);
            result = "ERR server";
        }
        LOG.info("Sabi Auth: redeem by discord {} -> {}", discord, result);
        String text = result;
        source.sendSuccess(() -> Component.literal(text), false);
        return result.startsWith("OK") ? 1 : 0;
    }

    /** Discord account {@code discord} vouches for code {@code code}: "OK joined|linked name" or "ERR reason name". */
    private String confirm(String code, Code c, String discord) throws IOException {
        KeyStore.Link link = c.handler() != null ? store.enroll(c.name(), c.key(), discord) : store.link(c.name(), discord);
        if (link == KeyStore.Link.OK && CODES.remove(code, c)) {
            if (c.handler() != null) c.handler().completeTask(AuthTask.TYPE);
            return (c.handler() != null ? "OK joined " : "OK linked ") + c.name();
        }
        return "ERR " + (link == KeyStore.Link.OTHER_OWNER ? "other-owner " : "old-key ") + c.name();
    }

    /** One-click login: the client caught Discord's redirect; swap the code off-thread, finish on the server thread. */
    private void onDiscordCode(MinecraftServer server, ServerConfigurationPacketListenerImpl handler, DiscordCode payload) {
        DiscordOAuth discord = this.discord;   // one config for the whole exchange, even if reloaded meanwhile
        if (discord == null || !payload.code().matches("[A-Za-z0-9]{1,128}")
                || !payload.verifier().matches("[A-Za-z0-9._~-]{43,128}")) return;
        Map.Entry<String, Code> held = null;
        for (Map.Entry<String, Code> e : CODES.entrySet()) {
            Code c = e.getValue();
            if (c.handler() == handler && c.state() != null && MessageDigest.isEqual(
                    c.state().getBytes(StandardCharsets.UTF_8), payload.state().getBytes(StandardCharsets.UTF_8))) held = e;
        }
        if (held == null) return;   // timed out, already confirmed, or not ours
        String code = held.getKey();
        Code c = held.getValue();
        // The client ends its PKCE verifier with a hash of the address it typed, and Discord checks the verifier
        // against what the client sent at authorize: a login made for another server can't be passed on here.
        if (!payload.verifier().endsWith("." + SabiAuth.hostTag(c.host()))) {
            CODES.remove(code, c);
            LOG.warn("Sabi Auth: Discord login for {} was made for another address than '{}': refused (relayed?)", c.name(), c.host());
            handler.disconnect(Component.literal("Вхід через Discord зроблено для іншого сервера."));
            return;
        }
        discord.memberId(payload.code(), payload.verifier()).whenComplete((id, err) -> server.execute(() -> {
            if (CODES.get(code) != c) return;   // gone meanwhile (timeout, /link, disconnect)
            if (err != null) {
                Throwable cause = err instanceof CompletionException && err.getCause() != null ? err.getCause() : err;
                if (cause instanceof DiscordOAuth.NotMember) {
                    CODES.remove(code, c);
                    LOG.info("Sabi Auth: {} authorized with Discord but isn't on the server", c.name());
                    handler.disconnect(Component.literal("Тебе немає на нашому Discord-сервері.\n"
                            + "Зайди туди (попроси запрошення в друзів) і підключайся ще раз."));
                } else {
                    LOG.warn("Sabi Auth: Discord login for {} failed: {}", c.name(), cause.toString());
                    ServerConfigurationNetworking.send(handler, new Waiting(
                            "Discord не відповів. Напиши боту Sabi: /link " + code));
                }
                return;
            }
            String result;
            try {
                result = confirm(code, c, id);
            } catch (IOException e) {
                LOG.error("Sabi Auth: can't save key store", e);
                handler.disconnect(Component.literal("Sabi Auth: помилка сервера, напиши адміну."));
                return;
            }
            LOG.info("Sabi Auth: Discord login by {} -> {}", id, result);
            if (result.startsWith("ERR other-owner")) {
                CODES.remove(code, c);
                handler.disconnect(Component.literal("Цей нік прив'язаний до іншого Discord-акаунта."));
            } else if (result.startsWith("ERR")) {
                CODES.remove(code, c);
                handler.disconnect(Component.literal("Цей нік уже має ключ, але ще не прив'язаний до Discord.\n"
                        + "Зайди зі своєї старої гри і прив'яжи Discord кодом із чату."));
            }
        }));
    }

    // ---------------------------------------------------------------- login

    private void handleResponse(ServerConfigurationPacketListenerImpl handler, Response payload) {
        byte[] nonce = NONCES.remove(handler);   // one answer per challenge: no replays
        String name = handler.getOwner().name(); // from the server's own login, never from the client
        String host = SabiAuth.host(payload.host());
        Set<String> addresses = this.addresses;
        if (!addresses.isEmpty() && !addresses.contains(host)) {
            LOG.warn("Sabi Auth: {} signed in for address '{}', not this server's {}: refused (relayed by another server?)",
                    name, host, addresses);
            handler.disconnect(Component.literal("Вхід підписано для адреси «" + host + "», а не для цього сервера.\n"
                    + "Підключайся напряму: " + addresses.iterator().next()));
            return;
        }
        SabiAuth.Result result;
        try {
            result = nonce == null ? SabiAuth.Result.BAD_SIGNATURE
                    : SabiAuth.authenticate(store, name, host, nonce, payload.publicKey(), payload.signature(), requireDiscord);
        } catch (IOException e) {
            LOG.error("Sabi Auth: can't save key store", e);
            handler.disconnect(Component.literal("Sabi Auth: помилка сервера, напиши адміну."));
            return;
        }
        LOG.info("Sabi Auth: {} -> {} via {}", name, result, host);
        if (result == SabiAuth.Result.OK) synchronized (seen) {
            seen.remove(host);
            seen.add(host);
            if (seen.size() > 5) seen.remove(seen.iterator().next());
        }
        switch (result) {
            case OK, REGISTERED -> handler.completeTask(AuthTask.TYPE);
            case NEEDS_LINK -> hold(handler, name, host, payload.publicKey());
            case KEY_MISMATCH -> handler.disconnect(Component.literal(
                    "Цей нік зареєстровано з іншим ключем. Перевстановив гру? Попроси адміна скинути ключ."));
            case BAD_SIGNATURE -> handler.disconnect(Component.literal("Sabi Auth: неправильний підпис."));
            case BANNED -> handler.disconnect(Component.literal("Твій ключ Sabi Auth забанено."));
        }
    }

    /** New key: keep the connection open on the connect screen with a code to enter in Discord. */
    private void hold(ServerConfigurationPacketListenerImpl handler, String name, String host, byte[] key) {
        if (store.hasKey(name) && store.discordOf(name) == null) {
            // An old player with a new key: a code can't prove it's them (anyone could be holding this key).
            handler.disconnect(Component.literal("Цей нік уже має ключ, але ще не прив'язаний до Discord.\n"
                    + "Зайди зі своєї старої гри (того ж ПК) і прив'яжи Discord кодом із чату.\n"
                    + "Загубив ключ? Попроси адміна скинути його (/sabiauth reset " + name + ")."));
            return;
        }
        if (!ServerConfigurationNetworking.canSend(handler, Waiting.TYPE)) {
            handler.disconnect(Component.literal("Онови мод Sabi Auth: потрібна версія з підтвердженням через Discord."));
            return;
        }
        // Whoever waits first keeps their place: a second login under the same name must not knock them out.
        if (heldBy(name) != null) {
            handler.disconnect(Component.literal("З цим ніком уже хтось чекає підтвердження в Discord.\n"
                    + "Якщо це ти, закрий старе вікно гри або зачекай кілька хвилин."));
            return;
        }
        String ip = ip(handler);
        long fromIp = CODES.values().stream().filter(c -> c.handler() != null && ip.equals(c.ip())).count();
        long held = CODES.values().stream().filter(c -> c.handler() != null).count();
        if (held >= MAX_HELD || fromIp >= MAX_HELD_PER_IP) {
            handler.disconnect(Component.literal("Забагато входів чекають підтвердження. Спробуй за кілька хвилин."));
            return;
        }
        boolean oneClick = discord != null && ServerConfigurationNetworking.canSend(handler, DiscordLogin.TYPE);
        String state = oneClick ? newState() : null;
        String code = newCode(new Code(name, key, handler, ip, System.currentTimeMillis() + HOLD_MS, state, host));
        if (oneClick) {
            ServerConfigurationNetworking.send(handler, new Waiting(
                    "Підтверди вхід у браузері (Discord)  ·  або напиши боту Sabi: /link " + code));
            ServerConfigurationNetworking.send(handler, new DiscordLogin(discord.clientId, discord.redirect, state));
        } else {
            ServerConfigurationNetworking.send(handler, new Waiting("Код: " + code + "  ·  напиши боту Sabi в Discord: /link " + code));
        }
    }

    /** OAuth2 state: ties Discord's redirect to this one waiting connection. */
    private static String newState() {
        byte[] b = new byte[24];
        RANDOM.nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    private static String ip(ServerConfigurationPacketListenerImpl handler) {
        SocketAddress a = handler.connection.getRemoteAddress();
        return a instanceof InetSocketAddress in && in.getAddress() != null ? in.getAddress().getHostAddress() : String.valueOf(a);
    }
}
