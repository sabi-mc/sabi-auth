package dev.sabi.auth.neoforge.mixin;

import dev.sabi.auth.neoforge.SabiAuthNeoForge;
import net.minecraft.network.DisconnectionDetails;
import net.minecraft.server.network.ServerConfigurationPacketListenerImpl;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

/** Frees a waiting player's code and IP slot when they close the game (Fabric API has an event for this). */
@Mixin(ServerConfigurationPacketListenerImpl.class)
public abstract class ConfigurationDisconnectMixin {
    @Inject(method = "onDisconnect", at = @At("HEAD"))
    private void sabiauth$disconnected(DisconnectionDetails details, CallbackInfo ci) {
        SabiAuthNeoForge.disconnected((ServerConfigurationPacketListenerImpl) (Object) this);
    }
}
