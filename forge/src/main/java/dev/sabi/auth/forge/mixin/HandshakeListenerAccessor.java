package dev.sabi.auth.forge.mixin;

import java.util.function.Consumer;
import net.minecraft.client.multiplayer.ClientHandshakePacketListenerImpl;
import net.minecraft.client.multiplayer.ServerData;
import net.minecraft.network.chat.Component;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.gen.Accessor;

/** The address the player typed (signed into the login), and the connect screen's status line. */
@Mixin(ClientHandshakePacketListenerImpl.class)
public interface HandshakeListenerAccessor {
    @Accessor("serverData") ServerData getServerData();
    @Accessor("updateStatus") Consumer<Component> getUpdateStatus();
}
