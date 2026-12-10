package dev.sabi.auth.fabric;

import com.mojang.brigadier.arguments.StringArgumentType;
import com.mojang.brigadier.builder.LiteralArgumentBuilder;
import dev.sabi.auth.AuthServer;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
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
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.server.network.ConfigurationTask;
import net.minecraft.server.network.ServerConfigurationPacketListenerImpl;

/**
 * Fabric layer: packets and events only, all logic is in {@link AuthServer}. The login runs as a configuration
 * task: the player is held in the configuration phase (before entering the world) until it checks out.
 */
public final class SabiAuthFabric implements ModInitializer {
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

    /** One logging-in player; equal for the same handler, which is what AuthServer keys on. */
    record Conn(ServerConfigurationPacketListenerImpl h) implements AuthServer.Connection {
        @Override public String name() { return h.getOwner().name(); }
        @Override public String ip() {
            SocketAddress a = h.connection.getRemoteAddress();
            return a instanceof InetSocketAddress in && in.getAddress() != null ? in.getAddress().getHostAddress() : String.valueOf(a);
        }
        @Override public boolean canWait() { return ServerConfigurationNetworking.canSend(h, Waiting.TYPE); }
        @Override public boolean canDiscordLogin() { return ServerConfigurationNetworking.canSend(h, DiscordLogin.TYPE); }
        @Override public void waiting(String text) { ServerConfigurationNetworking.send(h, new Waiting(text)); }
        @Override public void discordLogin(String clientId, String redirect, String state) {
            ServerConfigurationNetworking.send(h, new DiscordLogin(clientId, redirect, state));
        }
        @Override public void pass() { h.completeTask(AuthTask.TYPE); }
        @Override public void kick(String text) { h.disconnect(Component.literal(text)); }
    }

    private AuthServer auth;

    @Override
    public void onInitialize() {
        PayloadTypeRegistry.configurationS2C().register(Challenge.TYPE, Challenge.CODEC);
        PayloadTypeRegistry.configurationS2C().register(Waiting.TYPE, Waiting.CODEC);
        PayloadTypeRegistry.configurationC2S().register(Response.TYPE, Response.CODEC);
        PayloadTypeRegistry.configurationS2C().register(DiscordLogin.TYPE, DiscordLogin.CODEC);
        PayloadTypeRegistry.configurationC2S().register(DiscordCode.TYPE, DiscordCode.CODEC);

        // Also runs on clients: the integrated server (singleplayer/LAN) authenticates the same way.
        try {
            auth = new AuthServer(FabricLoader.getInstance().getConfigDir().resolve("sabiauth"));
        } catch (IOException e) {
            throw new UncheckedIOException("Sabi Auth: can't read config or key store", e);
        }

        ServerConfigurationConnectionEvents.CONFIGURE.register((handler, server) -> {
            if (!ServerConfigurationNetworking.canSend(handler, Challenge.TYPE)) {
                handler.disconnect(Component.literal(AuthServer.NEED_MOD));
                return;
            }
            handler.addTask(new AuthTask(auth.begin(new Conn(handler))));
        });
        ServerConfigurationConnectionEvents.DISCONNECT.register((handler, server) -> auth.onDisconnect(new Conn(handler)));
        ServerTickEvents.END_SERVER_TICK.register(server -> auth.tick());
        ServerPlayConnectionEvents.JOIN.register((handler, sender, server) -> {
            ServerPlayer player = handler.getPlayer();
            String code = auth.linkCode(player.getGameProfile().name());
            if (code != null) player.sendSystemMessage(linkMessage(code));
        });

        // Receivers run on the Netty thread; AuthServer runs on the server thread.
        ServerConfigurationNetworking.registerGlobalReceiver(Response.TYPE, (p, context) -> context.server().execute(() ->
                auth.onResponse(new Conn(context.networkHandler()), p.publicKey(), p.host(), p.signature())));
        ServerConfigurationNetworking.registerGlobalReceiver(DiscordCode.TYPE, (p, context) -> context.server().execute(() ->
                auth.onDiscordCode(new Conn(context.networkHandler()), p.state(), p.code(), p.verifier(), context.server())));

        CommandRegistrationCallback.EVENT.register((dispatcher, registryAccess, environment) ->
                dispatcher.register(command(Commands.literal("sabiauth").requires(Commands.hasPermission(Commands.LEVEL_ADMINS)))));
    }

    static Component linkMessage(String code) {
        return Component.literal("Прив'яжи нік до Discord: напиши боту ")
                .append(Component.literal("/link " + code).withStyle(ChatFormatting.GOLD, ChatFormatting.BOLD))
                .append(Component.literal(" (код діє 10 хв)"));
    }

    // ---------------------------------------------------------------- commands

    interface NameAction { boolean run(String name) throws IOException; }

    private LiteralArgumentBuilder<CommandSourceStack> command(LiteralArgumentBuilder<CommandSourceStack> root) {
        return root
                .then(playerAction("reset", auth::reset, false, "Key of %s reset.", "%s has no registered key."))
                .then(playerAction("ban", auth::ban, true, "Key of %s banned.", "%s has no registered key."))
                .then(playerAction("unban", auth::unban, false, "Key of %s unbanned.", "Key of %s is not banned."))
                .then(playerAction("unlink", auth::unlink, false, "%s unlinked from Discord.", "%s is not linked."))
                .then(playerAction("approve", auth::approve, false, "%s let in without Discord.", "%s is not waiting."))
                .then(playerAction("deny", auth::deny, false, "%s turned away.", "%s is not waiting."))
                // /sabiauth config: one status line; /sabiauth config <setting> <value>: save and apply now
                .then(Commands.literal("config").executes(ctx -> reply(ctx.getSource(), auth::config))
                        .then(Commands.argument("setting", StringArgumentType.word())
                                .suggests((ctx, b) -> SharedSuggestionProvider.suggest(AuthServer.SETTINGS.keySet(), b))
                                .then(Commands.argument("value", StringArgumentType.greedyString()).executes(ctx -> reply(ctx.getSource(),
                                        () -> auth.setConfig(StringArgumentType.getString(ctx, "setting"),
                                                StringArgumentType.getString(ctx, "value"), ctx.getSource().getTextName()))))))
                .then(Commands.literal("pending").executes(ctx -> reply(ctx.getSource(), auth::pending)))
                // Used by the Discord bot: /sabiauth redeem <code> <discord user id>
                .then(Commands.literal("redeem").then(Commands.argument("code", StringArgumentType.word())
                        .then(Commands.argument("discord", StringArgumentType.word()).executes(ctx -> {
                            String result = auth.redeem(StringArgumentType.getString(ctx, "code"), StringArgumentType.getString(ctx, "discord"));
                            ctx.getSource().sendSuccess(() -> Component.literal(result), false);
                            return result.startsWith("OK") ? 1 : 0;
                        }))));
    }

    interface Text { String get() throws IOException; }

    /** One line of feedback; a bad setting or an I/O error becomes a failure message. */
    private static int reply(CommandSourceStack source, Text text) {
        try {
            String t = text.get();
            source.sendSuccess(() -> Component.literal(t), false);
            return 1;
        } catch (IllegalArgumentException e) {
            source.sendFailure(Component.literal(e.getMessage()));
        } catch (IOException e) {
            AuthServer.LOG.error("Sabi Auth: can't read or save config", e);
            source.sendFailure(Component.literal("Can't read or save config, see the server log."));
        }
        return 0;
    }

    /** /sabiauth &lt;action&gt; &lt;player&gt;: works for offline players too, online names are suggested. */
    private static LiteralArgumentBuilder<CommandSourceStack> playerAction(String action, NameAction op, boolean kick,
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
                        AuthServer.LOG.error("Sabi Auth: can't save key store", e);
                        source.sendFailure(Component.literal("Can't save the key store, see the server log."));
                        return 0;
                    }
                    AuthServer.LOG.info("Sabi Auth: {} {} by {}", action, name, source.getTextName());
                    ServerPlayer online = source.getServer().getPlayerList().getPlayerByName(name);
                    if (kick && online != null) online.connection.disconnect(Component.literal("Твій ключ Sabi Auth забанено."));
                    source.sendSuccess(() -> Component.literal(done.formatted(name)), true);
                    return 1;
                }));
    }
}
