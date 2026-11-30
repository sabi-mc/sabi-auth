package dev.sabi.auth.fabric;

import com.mojang.brigadier.Command;
import com.mojang.brigadier.arguments.StringArgumentType;
import com.mojang.brigadier.context.CommandContext;
import com.mojang.brigadier.builder.LiteralArgumentBuilder;
import dev.sabi.auth.KeyStore;
import dev.sabi.auth.SabiAuth;
import java.io.IOException;
import java.io.Reader;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Properties;
import java.util.concurrent.ConcurrentHashMap;
import java.util.Collections;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.function.Consumer;
import net.fabricmc.api.ModInitializer;
import net.fabricmc.fabric.api.command.v2.CommandRegistrationCallback;
import net.fabricmc.fabric.api.event.lifecycle.v1.ServerTickEvents;
import net.fabricmc.fabric.api.networking.v1.PayloadTypeRegistry;
import net.fabricmc.fabric.api.networking.v1.ServerConfigurationConnectionEvents;
import net.fabricmc.fabric.api.networking.v1.ServerConfigurationNetworking;
import net.fabricmc.loader.api.FabricLoader;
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
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.server.network.ConfigurationTask;
import net.minecraft.server.network.ServerConfigurationPacketListenerImpl;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Server side. Auth runs as a configuration task: the player is held in the configuration phase
 * (before entering the world) until the signed challenge checks out, otherwise disconnected.
 */
public final class SabiAuthFabric implements ModInitializer {
    static final Logger LOG = LoggerFactory.getLogger("sabiauth");

    /** Server -> client: random nonce to sign. */
    public record Challenge(byte[] nonce) implements CustomPacketPayload {
        public static final Type<Challenge> TYPE = new Type<>(Identifier.fromNamespaceAndPath("sabiauth", "challenge"));
        public static final StreamCodec<FriendlyByteBuf, Challenge> CODEC =
                StreamCodec.composite(ByteBufCodecs.byteArray(64), Challenge::nonce, Challenge::new);
        @Override public Type<Challenge> type() { return TYPE; }
    }

    /** Client -> server: public key (X.509) + signature. Size-capped: this is untrusted input. */
    public record Response(byte[] publicKey, byte[] signature) implements CustomPacketPayload {
        public static final Type<Response> TYPE = new Type<>(Identifier.fromNamespaceAndPath("sabiauth", "response"));
        public static final StreamCodec<FriendlyByteBuf, Response> CODEC = StreamCodec.composite(
                ByteBufCodecs.byteArray(256), Response::publicKey,
                ByteBufCodecs.byteArray(256), Response::signature,
                Response::new);
        @Override public Type<Response> type() { return TYPE; }
    }

    /** Server -> client: shown on the connect screen while the key waits for approval. */
    public record Waiting(String message) implements CustomPacketPayload {
        public static final Type<Waiting> TYPE = new Type<>(Identifier.fromNamespaceAndPath("sabiauth", "waiting"));
        public static final StreamCodec<FriendlyByteBuf, Waiting> CODEC =
                StreamCodec.composite(ByteBufCodecs.stringUtf8(256), Waiting::message, Waiting::new);
        @Override public Type<Waiting> type() { return TYPE; }
    }

    record AuthTask(byte[] nonce) implements ConfigurationTask {
        static final Type TYPE = new Type("sabiauth:auth");
        @Override public void start(Consumer<Packet<?>> sender) {
            sender.accept(ServerConfigurationNetworking.createS2CPacket(new Challenge(nonce)));
        }
        @Override public Type type() { return TYPE; }
    }

    /** Nonce per pending connection; weak keys so dropped connections don't leak. */
    private static final Map<ServerConfigurationPacketListenerImpl, byte[]> PENDING =
            Collections.synchronizedMap(new WeakHashMap<>());

    /** A player held in the configuration phase until their pending key is approved (no rejoin needed). */
    record Held(ServerConfigurationPacketListenerImpl handler, long deadline) {}
    static final long HOLD_MS = 5 * 60_000L;
    /** Lowercase name -> held connection. Touched from the server thread and the disconnect event. */
    private static final Map<String, Held> HELD = new ConcurrentHashMap<>();

    private KeyStore store;
    /** From config/sabiauth/config.properties: new or changed keys wait for /sabiauth approve (the Discord bot). */
    private boolean requireApproval;

    @Override
    public void onInitialize() {
        PayloadTypeRegistry.configurationS2C().register(Challenge.TYPE, Challenge.CODEC);
        PayloadTypeRegistry.configurationS2C().register(Waiting.TYPE, Waiting.CODEC);
        PayloadTypeRegistry.configurationC2S().register(Response.TYPE, Response.CODEC);

        ServerConfigurationConnectionEvents.DISCONNECT.register((handler, server) ->
                HELD.values().removeIf(h -> h.handler() == handler));
        ServerTickEvents.END_SERVER_TICK.register(server -> {
            long now = System.currentTimeMillis();
            HELD.entrySet().removeIf(e -> {
                if (e.getValue().deadline() > now) return false;
                e.getValue().handler().disconnect(Component.literal(
                        "Час на підтвердження вийшов (5 хв).\nПрив'яжи нік у Discord (/link " + e.getKey() + ") і зайди ще раз."));
                return true;
            });
        });

        // Also runs on clients: the integrated server (singleplayer/LAN) authenticates the same way.
        Path dir = FabricLoader.getInstance().getConfigDir().resolve("sabiauth");
        try {
            store = new KeyStore(dir.resolve("keys.properties"));
            requireApproval = Boolean.parseBoolean(loadConfig(dir.resolve("config.properties")).getProperty("requireApproval"));
        } catch (IOException e) {
            throw new UncheckedIOException("Sabi Auth: can't read config or key store", e);
        }

        ServerConfigurationConnectionEvents.CONFIGURE.register((handler, server) -> {
            if (!ServerConfigurationNetworking.canSend(handler, Challenge.TYPE)) {
                handler.disconnect(Component.literal("На цьому сервері потрібен мод Sabi Auth."));
                return;
            }
            byte[] nonce = SabiAuth.newNonce();
            PENDING.put(handler, nonce);
            handler.addTask(new AuthTask(nonce));
        });

        CommandRegistrationCallback.EVENT.register((dispatcher, registryAccess, environment) -> dispatcher.register(
                Commands.literal("sabiauth").requires(Commands.hasPermission(Commands.LEVEL_ADMINS))
                        .then(adminAction("reset", (s, name, fp) -> s.reset(name), false,
                                "Key of %s reset: their next login registers a new key.", "%s has no registered key."))
                        .then(adminAction("ban", (s, name, fp) -> s.ban(name), true,
                                "Key of %s banned.", "%s has no registered key."))
                        .then(adminAction("unban", (s, name, fp) -> s.unban(name), false,
                                "Key of %s unbanned.", "Key of %s is not banned."))
                        .then(adminAction("approve", KeyStore::approve, false,
                                "Key of %s approved: they can join now.", "Nothing pending for %s (or another key is pending now)."))
                        .then(adminAction("deny", (s, name, fp) -> s.deny(name), false,
                                "Pending key of %s dropped.", "Nothing pending for %s."))
                        .then(Commands.literal("pending").executes(ctx -> {
                            // One line: RCON glues separate feedback messages together.
                            StringBuilder text = new StringBuilder("Pending:");
                            store.pending().forEach((name, fp) -> text.append(' ').append(name).append('=').append(fp).append(';'));
                            ctx.getSource().sendSuccess(() -> Component.literal(text.toString()), false);
                            return 1;
                        }))));

        // Receivers run on the Netty thread; config tasks belong to the server thread.
        ServerConfigurationNetworking.registerGlobalReceiver(Response.TYPE, (payload, context) ->
                context.server().execute(() -> handleResponse(context.networkHandler(), payload)));
    }

    /** Reads the config, creating it with defaults on first start so admins can find the switch. */
    private static Properties loadConfig(Path file) throws IOException {
        if (!Files.exists(file)) {
            Files.createDirectories(file.getParent());
            Files.writeString(file, """
                    # Sabi Auth
                    # false: the first key a name logs in with is registered (trust on first use).
                    # true:  new or changed keys wait for approval: /sabiauth pending | approve | deny (used by the Discord bot).
                    requireApproval=false
                    """);
        }
        Properties p = new Properties();
        try (Reader r = Files.newBufferedReader(file)) {
            p.load(r);
        }
        return p;
    }

    interface StoreAction { boolean apply(KeyStore store, String name, String fingerprint) throws IOException; }

    /**
     * /sabiauth &lt;action&gt; &lt;player&gt; [fingerprint]: works for offline players too, online names are suggested.
     * The fingerprint is only used by approve, to approve exactly the key the approver was shown.
     */
    private LiteralArgumentBuilder<CommandSourceStack> adminAction(String action, StoreAction op, boolean kick,
                                                                   String done, String nothing) {
        Command<CommandSourceStack> withoutFp = ctx -> runAction(ctx, action, op, kick, done, nothing, null);
        Command<CommandSourceStack> withFp = ctx -> runAction(ctx, action, op, kick, done, nothing,
                StringArgumentType.getString(ctx, "fingerprint"));
        return Commands.literal(action).then(Commands.argument("player", StringArgumentType.word())
                .suggests((ctx, builder) -> SharedSuggestionProvider.suggest(ctx.getSource().getServer().getPlayerNames(), builder))
                .executes(withoutFp)
                .then(Commands.argument("fingerprint", StringArgumentType.greedyString()).executes(withFp)));
    }

    private int runAction(CommandContext<CommandSourceStack> ctx, String action, StoreAction op, boolean kick,
                          String done, String nothing, String fingerprint) {
        String name = StringArgumentType.getString(ctx, "player");
        CommandSourceStack source = ctx.getSource();
        try {
            if (!op.apply(store, name, fingerprint)) {
                source.sendFailure(Component.literal(nothing.formatted(name)));
                return 0;
            }
        } catch (IOException e) {
            LOG.error("Sabi Auth: can't save key store", e);
            source.sendFailure(Component.literal("Can't save the key store, see the server log."));
            return 0;
        }
        LOG.info("Sabi Auth: {} {} by {}", action, name, source.getTextName());
        // A player waiting on the connect screen gets in (approve) or out (deny) right away.
        if (action.equals("approve") || action.equals("deny")) {
            Held held = HELD.remove(name.toLowerCase(Locale.ROOT));
            if (held != null && action.equals("approve")) held.handler().completeTask(AuthTask.TYPE);
            if (held != null && action.equals("deny")) held.handler().disconnect(Component.literal("Вхід відхилено в Discord."));
        }
        ServerPlayer online = source.getServer().getPlayerList().getPlayerByName(name);
        if (kick && online != null) online.connection.disconnect(Component.literal("Твій ключ Sabi Auth забанено."));
        source.sendSuccess(() -> Component.literal(done.formatted(name)), true);
        return 1;
    }

    /** Keep the connection open on the connect screen until approve / deny / timeout (older clients get a kick). */
    private static void hold(ServerConfigurationPacketListenerImpl handler, String name, String fingerprint) {
        if (!ServerConfigurationNetworking.canSend(handler, Waiting.TYPE)) {
            handler.disconnect(Component.literal("Новий ключ чекає підтвердження в Discord (бот Sabi). Підтверди і зайди знову."
                    + "\nЩе не прив'язав нік? /link " + name + "\n\nКлюч: " + fingerprint));
            return;
        }
        Held old = HELD.put(name.toLowerCase(Locale.ROOT), new Held(handler, System.currentTimeMillis() + HOLD_MS));
        if (old != null) old.handler().disconnect(Component.literal("Ти зайшов з іншого місця."));
        ServerConfigurationNetworking.send(handler, new Waiting("Підтверди вхід у Discord (/link " + name + ") · " + fingerprint));
    }

    private void handleResponse(ServerConfigurationPacketListenerImpl handler, Response payload) {
        byte[] nonce = PENDING.remove(handler);   // one answer per challenge: no replays
        String name = handler.getOwner().name();  // from the server's own login, never from the client
        SabiAuth.Result result;
        try {
            result = nonce == null ? SabiAuth.Result.BAD_SIGNATURE
                    : SabiAuth.authenticate(store, name, nonce, payload.publicKey(), payload.signature(), requireApproval);
        } catch (IOException e) {
            LOG.error("Sabi Auth: can't save key store", e);
            handler.disconnect(Component.literal("Sabi Auth: помилка сервера, напиши адміну."));
            return;
        }
        LOG.info("Sabi Auth: {} -> {}", name, result);
        switch (result) {
            case OK, REGISTERED -> handler.completeTask(AuthTask.TYPE);
            case PENDING -> hold(handler, name, SabiAuth.fingerprint(payload.publicKey()));
            case KEY_MISMATCH -> handler.disconnect(Component.literal(
                    "Цей нік зареєстровано з іншим ключем. Перевстановив гру? Попроси адміна скинути ключ."));
            case BAD_SIGNATURE -> handler.disconnect(Component.literal("Sabi Auth: неправильний підпис."));
            case BANNED -> handler.disconnect(Component.literal("Твій ключ Sabi Auth забанено."));
        }
    }
}

