package dev.sabi.auth.fabric;

import dev.sabi.auth.KeyStore;
import dev.sabi.auth.SabiAuth;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.Collections;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.function.Consumer;
import net.fabricmc.api.ModInitializer;
import net.fabricmc.fabric.api.networking.v1.PayloadTypeRegistry;
import net.fabricmc.fabric.api.networking.v1.ServerConfigurationConnectionEvents;
import net.fabricmc.fabric.api.networking.v1.ServerConfigurationNetworking;
import net.fabricmc.loader.api.FabricLoader;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.chat.Component;
import net.minecraft.network.codec.ByteBufCodecs;
import net.minecraft.network.codec.StreamCodec;
import net.minecraft.network.protocol.Packet;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.resources.Identifier;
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

    private KeyStore store;

    @Override
    public void onInitialize() {
        PayloadTypeRegistry.configurationS2C().register(Challenge.TYPE, Challenge.CODEC);
        PayloadTypeRegistry.configurationC2S().register(Response.TYPE, Response.CODEC);

        // Also runs on clients: the integrated server (singleplayer/LAN) authenticates the same way.
        try {
            store = new KeyStore(FabricLoader.getInstance().getConfigDir().resolve("sabiauth/keys.properties"));
        } catch (IOException e) {
            throw new UncheckedIOException("Sabi Auth: can't read key store", e);
        }

        ServerConfigurationConnectionEvents.CONFIGURE.register((handler, server) -> {
            if (!ServerConfigurationNetworking.canSend(handler, Challenge.TYPE)) {
                handler.disconnect(Component.literal("This server requires the Sabi Auth mod."));
                return;
            }
            byte[] nonce = SabiAuth.newNonce();
            PENDING.put(handler, nonce);
            handler.addTask(new AuthTask(nonce));
        });

        // Receivers run on the Netty thread; config tasks belong to the server thread.
        ServerConfigurationNetworking.registerGlobalReceiver(Response.TYPE, (payload, context) ->
                context.server().execute(() -> handleResponse(context.networkHandler(), payload)));
    }

    private void handleResponse(ServerConfigurationPacketListenerImpl handler, Response payload) {
        byte[] nonce = PENDING.remove(handler);   // one answer per challenge: no replays
        String name = handler.getOwner().name();  // from the server's own login, never from the client
        SabiAuth.Result result;
        try {
            result = nonce == null ? SabiAuth.Result.BAD_SIGNATURE
                    : SabiAuth.authenticate(store, name, nonce, payload.publicKey(), payload.signature(), true);
        } catch (IOException e) {
            LOG.error("Sabi Auth: can't save key store", e);
            handler.disconnect(Component.literal("Sabi Auth: server error, tell the admin."));
            return;
        }
        LOG.info("Sabi Auth: {} -> {}", name, result);
        switch (result) {
            case OK, REGISTERED -> handler.completeTask(AuthTask.TYPE);
            case KEY_MISMATCH -> handler.disconnect(Component.literal(
                    "This name is registered with another key. If you reinstalled the game, ask the admin to reset your key."));
            case NOT_REGISTERED -> handler.disconnect(Component.literal("Not registered on this server."));
            case BAD_SIGNATURE -> handler.disconnect(Component.literal("Sabi Auth: invalid signature."));
        }
    }
}
