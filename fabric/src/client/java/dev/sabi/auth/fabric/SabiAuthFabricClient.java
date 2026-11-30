package dev.sabi.auth.fabric;

import dev.sabi.auth.SabiAuth;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.security.KeyPair;
import net.fabricmc.api.ClientModInitializer;
import net.fabricmc.fabric.api.client.networking.v1.ClientConfigurationNetworking;
import net.fabricmc.loader.api.FabricLoader;
import net.minecraft.client.Minecraft;

/** Client side: answers the server's challenge with this install's key (created on first launch). */
public final class SabiAuthFabricClient implements ClientModInitializer {
    @Override
    public void onInitializeClient() {
        KeyPair key;
        try {
            // Game dir, not config/: modpack updates often overwrite config/, and losing the key locks you out.
            key = SabiAuth.loadOrCreateKey(FabricLoader.getInstance().getGameDir().resolve("sabiauth/client.key"));
        } catch (IOException e) {
            throw new UncheckedIOException("Sabi Auth: can't load or create the client key", e);
        }

        ClientConfigurationNetworking.registerGlobalReceiver(SabiAuthFabric.Challenge.TYPE, (payload, context) -> {
            String name = Minecraft.getInstance().getUser().getName();
            byte[] signature = SabiAuth.sign(key.getPrivate(), name, payload.nonce());
            context.responseSender().sendPacket(new SabiAuthFabric.Response(key.getPublic().getEncoded(), signature));
        });
    }
}
