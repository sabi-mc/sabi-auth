package dev.sabi.auth.fabric;

//? if >=1.20.5 {
import dev.sabi.auth.DiscordLoopback;
import dev.sabi.auth.SabiAuth;
import java.security.KeyPair;
import net.fabricmc.fabric.api.client.networking.v1.ClientConfigurationConnectionEvents;
import net.fabricmc.fabric.api.client.networking.v1.ClientConfigurationNetworking;
import net.fabricmc.fabric.api.client.networking.v1.ClientPlayConnectionEvents;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.screens.ConnectScreen;
import net.minecraft.network.chat.Component;
//? if >=1.21.11 {
import net.minecraft.util.Util;
//?} else {
/*import net.minecraft.Util;
*///?}

// Client half of ConfigPhase (1.20.5+).
final class ConfigPhaseClient {
    // Address of the server being joined, as the player typed it (normalized); "" in singleplayer.
    private static volatile String host = "";

    static void init(KeyPair key) {
        ClientConfigurationConnectionEvents.INIT.register((handler, client) ->
                host = handler.serverData == null ? "" : SabiAuth.host(handler.serverData.ip));
        ClientConfigurationNetworking.registerGlobalReceiver(ConfigPhase.Challenge.TYPE, (payload, context) -> {
            String name = Minecraft.getInstance().getUser().getName();
            String h = host;
            byte[] signature = SabiAuth.sign(key.getPrivate(), name, h, payload.nonce());
            context.responseSender().sendPacket(new ConfigPhase.Response(key.getPublic().getEncoded(), h, signature));
        });

        // The server holds us on the connect screen until the key is approved in Discord: say so there.
        ClientConfigurationNetworking.registerGlobalReceiver(ConfigPhase.Waiting.TYPE, (payload, context) ->
                Minecraft.getInstance().execute(() -> {
                    if (Minecraft.getInstance().screen instanceof ConnectScreen screen) {
                        screen.updateStatus(Component.literal(payload.message()));
                    }
                }));

        // One-click login: open Discord's authorize page, catch the redirect, pass the code on.
        ClientConfigurationNetworking.registerGlobalReceiver(ConfigPhase.DiscordLogin.TYPE, (p, context) ->
                DiscordLoopback.start(p.clientId(), p.redirectUri(), p.state(), host, uri -> Util.getPlatform().openUri(uri),
                        (state, code, verifier) -> Minecraft.getInstance().execute(() ->
                                context.responseSender().sendPacket(new ConfigPhase.DiscordCode(state, code, verifier)))));
        ClientConfigurationConnectionEvents.DISCONNECT.register((handler, client) -> DiscordLoopback.stop());
        ClientPlayConnectionEvents.JOIN.register((handler, sender, client) -> DiscordLoopback.stop());
    }
}
//?}
