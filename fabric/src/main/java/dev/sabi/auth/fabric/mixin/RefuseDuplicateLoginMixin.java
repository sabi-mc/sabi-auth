package dev.sabi.auth.fabric.mixin;

//? if >=1.20.5 {
import com.mojang.authlib.GameProfile;
import net.minecraft.network.chat.Component;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.network.ServerLoginPacketListenerImpl;
import org.spongepowered.asm.mixin.Final;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Shadow;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

// Vanilla kicks the player who is in the game when someone else logs in with the same name, and in offline mode
// that happens before Sabi Auth checks any key: anyone could kick anyone. Refuse the newcomer instead.
// ponytail: a real reconnect after a crash waits until the ghost session times out (~30 s).
@Mixin(ServerLoginPacketListenerImpl.class)
public abstract class RefuseDuplicateLoginMixin {
    @Shadow @Final MinecraftServer server;

    @Inject(method = "verifyLoginAndFinishConnectionSetup", at = @At("HEAD"), cancellable = true)
    private void sabiauth$refuseDuplicate(GameProfile profile, CallbackInfo ci) {
        var players = server.getPlayerList();
        //? if >=1.21.9 {
        java.util.UUID id = profile.id();
        String name = profile.name();
        //?} else {
        /*java.util.UUID id = profile.getId();
        String name = profile.getName();
        *///?}
        if (players.getPlayer(id) != null || players.getPlayerByName(name) != null) {
            ((ServerLoginPacketListenerImpl) (Object) this).disconnect(Component.literal(
                    "Цей нік уже в грі.\nЯкщо це ти й гра щойно вилетіла, зачекай 30 секунд і зайди знову."));
            ci.cancel();
        }
    }
}
//?}
