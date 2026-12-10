package dev.sabi.auth.neoforge;

import dev.sabi.auth.DiscordLoopback;
import dev.sabi.auth.SabiAuth;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.security.KeyPair;
import net.minecraft.Util;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.screens.ConnectScreen;
import net.minecraft.client.multiplayer.ClientCommonPacketListenerImpl;
import net.minecraft.network.chat.Component;
import net.neoforged.api.distmarker.Dist;
import net.neoforged.fml.common.Mod;
import net.neoforged.fml.loading.FMLPaths;
import net.neoforged.neoforge.client.event.ClientPlayerNetworkEvent;
import net.neoforged.neoforge.common.NeoForge;
import net.neoforged.neoforge.network.handling.IPayloadContext;

/** Client side: answers the server's challenge with this install's key (created on first launch). */
@Mod(value = "sabiauth", dist = Dist.CLIENT)
public final class SabiAuthNeoForgeClient {
    private static KeyPair key;

    public SabiAuthNeoForgeClient() {
        try {
            // Game dir, not config/: modpack updates often overwrite config/, and losing the key locks you out.
            key = SabiAuth.loadOrCreateKey(FMLPaths.GAMEDIR.get().resolve("sabiauth/client.key"));
        } catch (IOException e) {
            throw new UncheckedIOException("Sabi Auth: can't load or create the client key", e);
        }
        NeoForge.EVENT_BUS.addListener((ClientPlayerNetworkEvent.LoggingIn e) -> DiscordLoopback.stop());
        NeoForge.EVENT_BUS.addListener((ClientPlayerNetworkEvent.LoggingOut e) -> DiscordLoopback.stop());
    }

    /** Address of the server being joined, as the player typed it (normalized); "" in singleplayer. */
    private static String host(IPayloadContext ctx) {
        var data = ((ClientCommonPacketListenerImpl) ctx.listener()).serverData;
        return data == null ? "" : SabiAuth.host(data.ip);
    }

    static void challenge(SabiAuthNeoForge.Challenge p, IPayloadContext ctx) {
        String name = Minecraft.getInstance().getUser().getName();
        String h = host(ctx);
        byte[] signature = SabiAuth.sign(key.getPrivate(), name, h, p.nonce());
        ctx.reply(new SabiAuthNeoForge.Response(key.getPublic().getEncoded(), h, signature));
    }

    /** The server holds us on the connect screen until the key is approved in Discord: say so there. */
    static void waiting(SabiAuthNeoForge.Waiting p) {
        if (Minecraft.getInstance().screen instanceof ConnectScreen screen) screen.updateStatus(Component.literal(p.message()));
    }

    /** One-click login: open Discord's authorize page, catch the redirect, pass the code on. */
    static void discordLogin(SabiAuthNeoForge.DiscordLogin p, IPayloadContext ctx) {
        DiscordLoopback.start(p.clientId(), p.redirectUri(), p.state(), host(ctx), uri -> Util.getPlatform().openUri(uri),
                (state, code, verifier) -> Minecraft.getInstance().execute(() ->
                        ctx.reply(new SabiAuthNeoForge.DiscordCode(state, code, verifier))));
    }
}
