package dev.sabi.auth.fabric;

//? if >=1.20.5 {
import dev.sabi.auth.AuthServer;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.util.function.Consumer;
import net.fabricmc.fabric.api.networking.v1.PayloadTypeRegistry;
import net.fabricmc.fabric.api.networking.v1.ServerConfigurationConnectionEvents;
import net.fabricmc.fabric.api.networking.v1.ServerConfigurationNetworking;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.chat.Component;
import net.minecraft.network.codec.ByteBufCodecs;
import net.minecraft.network.codec.StreamCodec;
import net.minecraft.network.protocol.Packet;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.resources.Identifier;
import net.minecraft.server.network.ConfigurationTask;
import net.minecraft.server.network.ServerConfigurationPacketListenerImpl;

// 1.20.5+: the login runs as a configuration task, the player is held in the configuration phase (before entering
// the world) until it checks out. 1.20.1 has no configuration phase: see LoginPhase.
final class ConfigPhase {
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
        @Override public String name() { return SabiAuthFabric.profileName(h.getOwner()); }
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

    static void init(AuthServer auth) {
        PayloadTypeRegistry.configurationS2C().register(Challenge.TYPE, Challenge.CODEC);
        PayloadTypeRegistry.configurationS2C().register(Waiting.TYPE, Waiting.CODEC);
        PayloadTypeRegistry.configurationC2S().register(Response.TYPE, Response.CODEC);
        PayloadTypeRegistry.configurationS2C().register(DiscordLogin.TYPE, DiscordLogin.CODEC);
        PayloadTypeRegistry.configurationC2S().register(DiscordCode.TYPE, DiscordCode.CODEC);

        ServerConfigurationConnectionEvents.CONFIGURE.register((handler, server) -> {
            if (!ServerConfigurationNetworking.canSend(handler, Challenge.TYPE)) {
                handler.disconnect(Component.literal(AuthServer.needMod()));
                return;
            }
            handler.addTask(new AuthTask(auth.begin(new Conn(handler))));
        });
        ServerConfigurationConnectionEvents.DISCONNECT.register((handler, server) -> auth.onDisconnect(new Conn(handler)));
        // Receivers run on the Netty thread; AuthServer runs on the server thread.
        ServerConfigurationNetworking.registerGlobalReceiver(Response.TYPE, (p, context) -> context.server().execute(() ->
                auth.onResponse(new Conn(context.networkHandler()), p.publicKey(), p.host(), p.signature())));
        ServerConfigurationNetworking.registerGlobalReceiver(DiscordCode.TYPE, (p, context) -> context.server().execute(() ->
                auth.onDiscordCode(new Conn(context.networkHandler()), p.state(), p.code(), p.verifier(), context.server())));

    }
}
//?}
