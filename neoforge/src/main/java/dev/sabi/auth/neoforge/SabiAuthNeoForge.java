package dev.sabi.auth.neoforge;

import com.mojang.brigadier.arguments.StringArgumentType;
import com.mojang.brigadier.builder.LiteralArgumentBuilder;
import dev.sabi.auth.AuthServer;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.util.function.Consumer;
import net.minecraft.ChatFormatting;
import net.minecraft.commands.CommandSourceStack;
import net.minecraft.commands.Commands;
import net.minecraft.commands.SharedSuggestionProvider;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.chat.Component;
import net.minecraft.network.codec.ByteBufCodecs;
import net.minecraft.network.codec.StreamCodec;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.resources.ResourceLocation;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.server.network.ConfigurationTask;
import net.minecraft.server.network.ServerConfigurationPacketListenerImpl;
import net.neoforged.bus.api.IEventBus;
import net.neoforged.fml.common.Mod;
import net.neoforged.fml.loading.FMLPaths;
import net.neoforged.neoforge.common.NeoForge;
import net.neoforged.neoforge.event.RegisterCommandsEvent;
import net.neoforged.neoforge.event.entity.player.PlayerEvent;
import net.neoforged.neoforge.event.tick.ServerTickEvent;
import net.neoforged.neoforge.network.configuration.ICustomConfigurationTask;
import net.neoforged.neoforge.network.event.RegisterConfigurationTasksEvent;
import net.neoforged.neoforge.network.event.RegisterPayloadHandlersEvent;
import net.neoforged.neoforge.network.registration.PayloadRegistrar;
import net.neoforged.neoforge.server.ServerLifecycleHooks;

/**
 * NeoForge layer: packets and events only, all logic is in {@link AuthServer}. Same wire format as the Fabric
 * build, so either client works with either server. The login runs as a configuration task.
 */
@Mod("sabiauth")
public final class SabiAuthNeoForge {
    // Channels are versioned: a client from before the address binding (0.4) has no challenge_v2 and is told to update.

    public record Challenge(byte[] nonce) implements CustomPacketPayload {
        public static final Type<Challenge> TYPE = new Type<>(id("challenge_v2"));
        public static final StreamCodec<FriendlyByteBuf, Challenge> CODEC =
                StreamCodec.composite(ByteBufCodecs.byteArray(64), Challenge::nonce, Challenge::new);
        @Override public Type<Challenge> type() { return TYPE; }
    }

    /** Untrusted input: size-capped. */
    public record Response(byte[] publicKey, String host, byte[] signature) implements CustomPacketPayload {
        public static final Type<Response> TYPE = new Type<>(id("response_v2"));
        public static final StreamCodec<FriendlyByteBuf, Response> CODEC = StreamCodec.composite(
                ByteBufCodecs.byteArray(256), Response::publicKey,
                ByteBufCodecs.stringUtf8(255), Response::host,
                ByteBufCodecs.byteArray(256), Response::signature,
                Response::new);
        @Override public Type<Response> type() { return TYPE; }
    }

    public record Waiting(String message) implements CustomPacketPayload {
        public static final Type<Waiting> TYPE = new Type<>(id("waiting"));
        public static final StreamCodec<FriendlyByteBuf, Waiting> CODEC =
                StreamCodec.composite(ByteBufCodecs.stringUtf8(256), Waiting::message, Waiting::new);
        @Override public Type<Waiting> type() { return TYPE; }
    }

    public record DiscordLogin(String clientId, String redirectUri, String state) implements CustomPacketPayload {
        public static final Type<DiscordLogin> TYPE = new Type<>(id("discord_login"));
        public static final StreamCodec<FriendlyByteBuf, DiscordLogin> CODEC = StreamCodec.composite(
                ByteBufCodecs.stringUtf8(32), DiscordLogin::clientId,
                ByteBufCodecs.stringUtf8(128), DiscordLogin::redirectUri,
                ByteBufCodecs.stringUtf8(64), DiscordLogin::state,
                DiscordLogin::new);
        @Override public Type<DiscordLogin> type() { return TYPE; }
    }

    /** Untrusted input: size-capped. */
    public record DiscordCode(String state, String code, String verifier) implements CustomPacketPayload {
        public static final Type<DiscordCode> TYPE = new Type<>(id("discord_code"));
        public static final StreamCodec<FriendlyByteBuf, DiscordCode> CODEC = StreamCodec.composite(
                ByteBufCodecs.stringUtf8(64), DiscordCode::state,
                ByteBufCodecs.stringUtf8(128), DiscordCode::code,
                ByteBufCodecs.stringUtf8(128), DiscordCode::verifier,
                DiscordCode::new);
        @Override public Type<DiscordCode> type() { return TYPE; }
    }

    private static ResourceLocation id(String path) { return ResourceLocation.fromNamespaceAndPath("sabiauth", path); }

    record AuthTask(byte[] nonce) implements ICustomConfigurationTask {
        static final ConfigurationTask.Type TYPE = new ConfigurationTask.Type("sabiauth:auth");
        @Override public void run(Consumer<CustomPacketPayload> sender) { sender.accept(new Challenge(nonce)); }
        @Override public ConfigurationTask.Type type() { return TYPE; }
    }

    /** One logging-in player; equal for the same handler, which is what AuthServer keys on. */
    record Conn(ServerConfigurationPacketListenerImpl h) implements AuthServer.Connection {
        @Override public String name() { return h.getOwner().getName(); }
        @Override public String ip() {
            SocketAddress a = h.getConnection().getRemoteAddress();
            return a instanceof InetSocketAddress in && in.getAddress() != null ? in.getAddress().getHostAddress() : String.valueOf(a);
        }
        @Override public boolean canWait() { return h.hasChannel(Waiting.TYPE); }
        @Override public boolean canDiscordLogin() { return h.hasChannel(DiscordLogin.TYPE); }
        @Override public void waiting(String text) { h.send(new Waiting(text)); }
        @Override public void discordLogin(String clientId, String redirect, String state) {
            h.send(new DiscordLogin(clientId, redirect, state));
        }
        @Override public void pass() { h.finishCurrentTask(AuthTask.TYPE); }
        @Override public void kick(String text) { h.disconnect(Component.literal(text)); }
    }

    /** Static for the mixin that reports configuration-phase disconnects (NeoForge has no event for them). */
    public static AuthServer auth;

    public SabiAuthNeoForge(IEventBus modBus) {
        // Also on clients: the integrated server (singleplayer/LAN) authenticates the same way.
        try {
            auth = new AuthServer(FMLPaths.CONFIGDIR.get().resolve("sabiauth"));
        } catch (IOException e) {
            throw new UncheckedIOException("Sabi Auth: can't read config or key store", e);
        }
        modBus.addListener(SabiAuthNeoForge::registerPayloads);
        modBus.addListener(SabiAuthNeoForge::registerTasks);
        NeoForge.EVENT_BUS.addListener((ServerTickEvent.Post e) -> auth.tick());
        NeoForge.EVENT_BUS.addListener((PlayerEvent.PlayerLoggedInEvent e) -> {
            if (!(e.getEntity() instanceof ServerPlayer player)) return;
            String code = auth.linkCode(player.getGameProfile().getName());
            if (code != null) player.sendSystemMessage(linkMessage(code));
        });
        NeoForge.EVENT_BUS.addListener((RegisterCommandsEvent e) ->
                e.getDispatcher().register(command(Commands.literal("sabiauth").requires(s -> s.hasPermission(Commands.LEVEL_ADMINS)))));
    }

    private static void registerPayloads(RegisterPayloadHandlersEvent event) {
        // Optional, so a client without the mod gets our "install Sabi Auth" message instead of NeoForge's channel list.
        // Handlers run on the main thread (the default); client handlers live in a class the server never loads.
        PayloadRegistrar r = event.registrar("1").optional();
        r.configurationToClient(Challenge.TYPE, Challenge.CODEC, (p, ctx) -> SabiAuthNeoForgeClient.challenge(p, ctx));
        r.configurationToClient(Waiting.TYPE, Waiting.CODEC, (p, ctx) -> SabiAuthNeoForgeClient.waiting(p));
        r.configurationToClient(DiscordLogin.TYPE, DiscordLogin.CODEC, (p, ctx) -> SabiAuthNeoForgeClient.discordLogin(p, ctx));
        r.configurationToServer(Response.TYPE, Response.CODEC, (p, ctx) ->
                auth.onResponse(new Conn((ServerConfigurationPacketListenerImpl) ctx.listener()), p.publicKey(), p.host(), p.signature()));
        r.configurationToServer(DiscordCode.TYPE, DiscordCode.CODEC, (p, ctx) ->
                auth.onDiscordCode(new Conn((ServerConfigurationPacketListenerImpl) ctx.listener()), p.state(), p.code(), p.verifier(),
                        ServerLifecycleHooks.getCurrentServer()));
    }

    private static void registerTasks(RegisterConfigurationTasksEvent event) {
        var h = (ServerConfigurationPacketListenerImpl) event.getListener();
        if (!h.hasChannel(Challenge.TYPE)) {
            h.disconnect(Component.literal(AuthServer.NEED_MOD));
            return;
        }
        event.register(new AuthTask(auth.begin(new Conn(h))));
    }

    /** Called by the mixin when a connection drops during configuration. */
    public static void disconnected(ServerConfigurationPacketListenerImpl h) {
        if (auth != null) auth.onDisconnect(new Conn(h));
    }

    static Component linkMessage(String code) {
        return Component.literal("Прив'яжи нік до Discord: напиши боту ")
                .append(Component.literal("/link " + code).withStyle(ChatFormatting.GOLD, ChatFormatting.BOLD))
                .append(Component.literal(" (код діє 10 хв)"));
    }

    // ---------------------------------------------------------------- commands (same as the Fabric build)

    interface NameAction { boolean run(String name) throws IOException; }

    private static LiteralArgumentBuilder<CommandSourceStack> command(LiteralArgumentBuilder<CommandSourceStack> root) {
        return root
                .then(playerAction("reset", auth::reset, false, "Key of %s reset.", "%s has no registered key."))
                .then(playerAction("ban", auth::ban, true, "Key of %s banned.", "%s has no registered key."))
                .then(playerAction("unban", auth::unban, false, "Key of %s unbanned.", "Key of %s is not banned."))
                .then(playerAction("unlink", auth::unlink, false, "%s unlinked from Discord.", "%s is not linked."))
                .then(playerAction("approve", auth::approve, false, "%s let in without Discord.", "%s is not waiting."))
                .then(playerAction("deny", auth::deny, false, "%s turned away.", "%s is not waiting."))
                .then(Commands.literal("config").executes(ctx -> reply(ctx.getSource(), auth::config))
                        .then(Commands.argument("setting", StringArgumentType.word())
                                .suggests((ctx, b) -> SharedSuggestionProvider.suggest(AuthServer.SETTINGS.keySet(), b))
                                .then(Commands.argument("value", StringArgumentType.greedyString()).executes(ctx -> reply(ctx.getSource(),
                                        () -> auth.setConfig(StringArgumentType.getString(ctx, "setting"),
                                                StringArgumentType.getString(ctx, "value"), ctx.getSource().getTextName()))))))
                .then(Commands.literal("pending").executes(ctx -> reply(ctx.getSource(), auth::pending)))
                .then(Commands.literal("redeem").then(Commands.argument("code", StringArgumentType.word())
                        .then(Commands.argument("discord", StringArgumentType.word()).executes(ctx -> {
                            String result = auth.redeem(StringArgumentType.getString(ctx, "code"), StringArgumentType.getString(ctx, "discord"));
                            ctx.getSource().sendSuccess(() -> Component.literal(result), false);
                            return result.startsWith("OK") ? 1 : 0;
                        }))));
    }

    interface Text { String get() throws IOException; }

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
