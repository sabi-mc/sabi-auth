package dev.sabi.auth.fabric;

import dev.sabi.auth.DiscordLoopback;
import dev.sabi.auth.SabiAuth;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.security.KeyPair;
import net.fabricmc.api.ClientModInitializer;
import net.fabricmc.fabric.api.client.networking.v1.ClientConfigurationConnectionEvents;
import net.fabricmc.fabric.api.client.networking.v1.ClientConfigurationNetworking;
import net.fabricmc.fabric.api.client.networking.v1.ClientPlayConnectionEvents;
import net.fabricmc.loader.api.FabricLoader;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.screens.ConnectScreen;
import net.minecraft.network.chat.Component;
import net.minecraft.util.Util;

/** Client side: answers the server's challenge with this install's key (created on first launch). */
public final class SabiAuthFabricClient implements ClientModInitializer {
    /** Address of the server being joined, as the player typed it (normalized); "" in singleplayer. */
    private static volatile String host = "";

    @Override
    public void onInitializeClient() {
        KeyPair key;
        try {
            // Game dir, not config/: modpack updates often overwrite config/, and losing the key locks you out.
            key = SabiAuth.loadOrCreateKey(FabricLoader.getInstance().getGameDir().resolve("sabiauth/client.key"));
        } catch (IOException e) {
            throw new UncheckedIOException("Sabi Auth: can't load or create the client key", e);
        }

        ClientConfigurationConnectionEvents.INIT.register((handler, client) ->
                host = handler.serverData == null ? "" : SabiAuth.host(handler.serverData.ip));
        ClientConfigurationNetworking.registerGlobalReceiver(SabiAuthFabric.Challenge.TYPE, (payload, context) -> {
            String name = Minecraft.getInstance().getUser().getName();
            String h = host;
            byte[] signature = SabiAuth.sign(key.getPrivate(), name, h, payload.nonce());
            context.responseSender().sendPacket(new SabiAuthFabric.Response(key.getPublic().getEncoded(), h, signature));
        });

        // The server holds us on the connect screen until the key is approved in Discord: say so there.
        ClientConfigurationNetworking.registerGlobalReceiver(SabiAuthFabric.Waiting.TYPE, (payload, context) ->
                Minecraft.getInstance().execute(() -> {
                    if (Minecraft.getInstance().screen instanceof ConnectScreen screen) {
                        screen.updateStatus(Component.literal(payload.message()));
                    }
                }));

        // One-click login: open Discord's authorize page, catch the redirect, pass the code on.
        ClientConfigurationNetworking.registerGlobalReceiver(SabiAuthFabric.DiscordLogin.TYPE, (p, context) ->
                DiscordLoopback.start(p.clientId(), p.redirectUri(), p.state(), host, uri -> Util.getPlatform().openUri(uri),
                        (state, code, verifier) -> Minecraft.getInstance().execute(() ->
                                context.responseSender().sendPacket(new SabiAuthFabric.DiscordCode(state, code, verifier)))));
        ClientConfigurationConnectionEvents.DISCONNECT.register((handler, client) -> DiscordLoopback.stop());
        ClientPlayConnectionEvents.JOIN.register((handler, sender, client) -> DiscordLoopback.stop());
    }
}
