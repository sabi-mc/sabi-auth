package dev.sabi.auth.forge.mixin;

import dev.sabi.auth.forge.SabiAuthForge;
import net.minecraft.network.Connection;
import net.minecraft.server.network.ServerLoginPacketListenerImpl;
import org.spongepowered.asm.mixin.Final;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Shadow;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

/**
 * Vanilla drops a login after 600 ticks (30 s). A player waiting for Discord may need up to 5 minutes: Sabi Auth
 * times them out itself, so keep vanilla's counter at zero while they wait.
 */
@Mixin(ServerLoginPacketListenerImpl.class)
public abstract class HoldLoginMixin {
    @Shadow @Final Connection connection;
    @Shadow private int tick;

    @Inject(method = "tick", at = @At("HEAD"))
    private void sabiauth$hold(CallbackInfo ci) {
        if (SabiAuthForge.isHeld(connection)) tick = 0;
    }
}
