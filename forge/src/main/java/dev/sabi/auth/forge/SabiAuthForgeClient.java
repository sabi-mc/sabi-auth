package dev.sabi.auth.forge;

import dev.sabi.auth.DiscordLoopback;
import dev.sabi.auth.SabiAuth;
import dev.sabi.auth.forge.mixin.HandshakeListenerAccessor;
import io.netty.buffer.Unpooled;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.security.KeyPair;
import java.util.function.Consumer;
import net.minecraft.Util;
import net.minecraft.client.Minecraft;
import net.minecraft.client.multiplayer.ServerData;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.chat.Component;
import net.minecraftforge.client.event.ClientPlayerNetworkEvent;
import net.minecraftforge.common.MinecraftForge;
import net.minecraftforge.fml.loading.FMLPaths;
import net.minecraftforge.network.NetworkEvent;

/** Client side: answers the server's login queries with this install's key (created on first launch). */
final class SabiAuthForgeClient {
    private static KeyPair key;

    static void init() {
        try {
            // Game dir, not config/: modpack updates often overwrite config/, and losing the key locks you out.
            key = SabiAuth.loadOrCreateKey(FMLPaths.GAMEDIR.get().resolve("sabiauth/client.key"));
        } catch (IOException e) {
            throw new UncheckedIOException("Sabi Auth: can't load or create the client key", e);
        }
        MinecraftForge.EVENT_BUS.addListener((ClientPlayerNetworkEvent.LoggingIn e) -> DiscordLoopback.stop());
        MinecraftForge.EVENT_BUS.addListener((ClientPlayerNetworkEvent.LoggingOut e) -> DiscordLoopback.stop());
    }

    /** Every query gets a reply (vanilla login expects one); runs on the Netty thread. */
    static void handle(FriendlyByteBuf buf, NetworkEvent.Context ctx) {
        var listener = ctx.getNetworkManager().getPacketListener() instanceof HandshakeListenerAccessor a ? a : null;
        switch (buf.readByte()) {
            case SabiAuthForge.CHALLENGE -> {
                byte[] nonce = buf.readByteArray(64);
                ServerData data = listener == null ? null : listener.getServerData();
                String host = data == null ? "" : SabiAuth.host(data.ip);
                String name = Minecraft.getInstance().getUser().getName();
                byte[] signature = SabiAuth.sign(key.getPrivate(), name, host, nonce);
                reply(ctx, SabiAuthForge.RESPONSE, b -> {
                    b.writeByteArray(key.getPublic().getEncoded());
                    b.writeUtf(host, 255);
                    b.writeByteArray(signature);
                });
            }
            case SabiAuthForge.WAITING -> {
                // The server holds us on the connect screen until the key is approved in Discord: say so there.
                String message = buf.readUtf(256);
                reply(ctx, SabiAuthForge.ACK, b -> {});
                if (listener != null) Minecraft.getInstance().execute(() -> listener.getUpdateStatus().accept(Component.literal(message)));
            }
            case SabiAuthForge.DISCORD_LOGIN -> {
                // One-click login: open Discord's authorize page, catch the redirect, pass the code on.
                String clientId = buf.readUtf(32), redirect = buf.readUtf(128), state = buf.readUtf(64);
                reply(ctx, SabiAuthForge.ACK, b -> {});
                ServerData data = listener == null ? null : listener.getServerData();
                String host = data == null ? "" : SabiAuth.host(data.ip);
                DiscordLoopback.start(clientId, redirect, state, host, uri -> Util.getPlatform().openUri(uri),
                        (s, code, verifier) -> reply(ctx, SabiAuthForge.DISCORD_CODE,
                                b -> b.writeUtf(s, 64).writeUtf(code, 128).writeUtf(verifier, 128)));
            }
            default -> reply(ctx, SabiAuthForge.ACK, b -> {});   // PING
        }
    }

    private static void reply(NetworkEvent.Context ctx, int type, Consumer<FriendlyByteBuf> body) {
        FriendlyByteBuf buf = new FriendlyByteBuf(Unpooled.buffer());
        buf.writeByte(type);
        body.accept(buf);
        ctx.getPacketDispatcher().sendPacket(SabiAuthForge.CHANNEL, buf);
    }
}
