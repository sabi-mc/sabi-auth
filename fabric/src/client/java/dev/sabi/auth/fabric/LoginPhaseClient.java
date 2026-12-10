package dev.sabi.auth.fabric;

//? if <1.20.5 {
/*import dev.sabi.auth.DiscordLoopback;
import dev.sabi.auth.SabiAuth;
import java.security.KeyPair;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicReference;
import net.fabricmc.fabric.api.client.networking.v1.ClientLoginConnectionEvents;
import net.fabricmc.fabric.api.client.networking.v1.ClientLoginNetworking;
import net.fabricmc.fabric.api.client.networking.v1.ClientPlayConnectionEvents;
import net.fabricmc.fabric.api.networking.v1.PacketByteBufs;
import net.minecraft.Util;
import net.minecraft.client.gui.screens.ConnectScreen;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.chat.Component;

// Client half of LoginPhase (1.20.1): every server query gets an answer at once, the Discord code rides on a poll.
final class LoginPhaseClient {
    private static volatile String host = "";
    private static final AtomicReference<String[]> discordCode = new AtomicReference<>(); // state, code, verifier

    static void init(KeyPair key) {
        ClientLoginConnectionEvents.INIT.register((handler, client) -> {
            host = handler.serverData == null ? "" : SabiAuth.host(handler.serverData.ip);
            discordCode.set(null);
        });
        ClientLoginNetworking.registerGlobalReceiver(LoginPhase.CHALLENGE, (client, handler, buf, listeners) -> {
            byte[] nonce = buf.readByteArray(64);
            String h = host;
            FriendlyByteBuf out = PacketByteBufs.create();
            out.writeByteArray(key.getPublic().getEncoded());
            out.writeUtf(h, 255);
            out.writeByteArray(SabiAuth.sign(key.getPrivate(), client.getUser().getName(), h, nonce));
            return CompletableFuture.completedFuture(out);
        });
        // The server holds us on the connect screen until the key is approved in Discord: say so there.
        ClientLoginNetworking.registerGlobalReceiver(LoginPhase.WAITING, (client, handler, buf, listeners) -> {
            String text = buf.readUtf(256);
            client.execute(() -> {
                if (client.screen instanceof ConnectScreen screen) screen.updateStatus(Component.literal(text));
            });
            return CompletableFuture.completedFuture(PacketByteBufs.empty());
        });
        // One-click login: open Discord's authorize page, catch the redirect, keep the code for the next poll.
        ClientLoginNetworking.registerGlobalReceiver(LoginPhase.DISCORD_LOGIN, (client, handler, buf, listeners) -> {
            String clientId = buf.readUtf(32);
            String redirect = buf.readUtf(128);
            String state = buf.readUtf(64);
            String h = host;
            client.execute(() -> DiscordLoopback.start(clientId, redirect, state, h, uri -> Util.getPlatform().openUri(uri),
                    (s, code, verifier) -> discordCode.set(new String[] {s, code, verifier})));
            return CompletableFuture.completedFuture(PacketByteBufs.empty());
        });
        ClientLoginNetworking.registerGlobalReceiver(LoginPhase.POLL, (client, handler, buf, listeners) -> {
            FriendlyByteBuf out = PacketByteBufs.create();
            String[] c = discordCode.getAndSet(null);
            if (c != null) for (String s : c) out.writeUtf(s);
            return CompletableFuture.completedFuture(out);
        });
        ClientLoginConnectionEvents.DISCONNECT.register((handler, client) -> DiscordLoopback.stop());
        ClientPlayConnectionEvents.JOIN.register((handler, sender, client) -> DiscordLoopback.stop());
    }
}
*///?}
