package dev.sabi.auth.fabric.mixin;

//? if <1.20.5 {
/*import dev.sabi.auth.fabric.LoginPhase;
import net.minecraft.server.network.ServerLoginPacketListenerImpl;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Shadow;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

// 1.20.1: vanilla drops a login after 600 ticks (30 s); a player waiting for Discord may need minutes.
@Mixin(ServerLoginPacketListenerImpl.class)
public abstract class HoldLoginMixin {
    @Shadow private int tick;

    @Inject(method = "tick", at = @At("HEAD"))
    private void sabiauth$hold(CallbackInfo ci) {
        if (LoginPhase.isHeld((ServerLoginPacketListenerImpl) (Object) this)) tick = 0;
    }
}
*///?}
