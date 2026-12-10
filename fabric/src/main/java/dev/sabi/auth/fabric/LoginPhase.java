package dev.sabi.auth.fabric;

//? if <1.20.5 {
/*import dev.sabi.auth.AuthServer;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import net.fabricmc.fabric.api.event.lifecycle.v1.ServerTickEvents;
import net.fabricmc.fabric.api.networking.v1.PacketByteBufs;
import net.fabricmc.fabric.api.networking.v1.PacketSender;
import net.fabricmc.fabric.api.networking.v1.ServerLoginConnectionEvents;
import net.fabricmc.fabric.api.networking.v1.ServerLoginNetworking;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.chat.Component;
import net.minecraft.resources.Identifier;
import net.minecraft.server.network.ServerLoginPacketListenerImpl;

// 1.20.1 has no configuration phase: the server holds the login with Fabric API login queries until the key checks
// out. A query is request/response only, so the client can't send the Discord code by itself: while the player is
// held the server polls once a second, which also keeps the connection from timing out after 30 s of silence.
public final class LoginPhase {
    static final Identifier CHALLENGE = new Identifier("sabiauth", "challenge_v2");
    static final Identifier WAITING = new Identifier("sabiauth", "waiting");
    static final Identifier DISCORD_LOGIN = new Identifier("sabiauth", "discord_login");
    static final Identifier POLL = new Identifier("sabiauth", "poll");
    private static final int POLL_TICKS = 20;

    private static final class Pending {
        final PacketSender sender;
        final CompletableFuture<Void> done = new CompletableFuture<>();
        boolean held; // server thread only, like ticks
        int ticks;
        Pending(PacketSender sender) { this.sender = sender; }
    }

    private static final Map<ServerLoginPacketListenerImpl, Pending> PENDING = new ConcurrentHashMap<>();

    // HoldLoginMixin: vanilla drops a login after 30 s, a held player may wait minutes for Discord.
    public static boolean isHeld(ServerLoginPacketListenerImpl h) {
        Pending p = PENDING.get(h);
        return p != null && p.held;
    }

    record Conn(ServerLoginPacketListenerImpl h) implements AuthServer.Connection {
        @Override public String name() { return SabiAuthFabric.profileName(h.gameProfile); }
        @Override public String ip() {
            SocketAddress a = h.connection.getRemoteAddress();
            return a instanceof InetSocketAddress in && in.getAddress() != null ? in.getAddress().getHostAddress() : String.valueOf(a);
        }
        // Our 1.20.1 client always has both
        @Override public boolean canWait() { return true; }
        @Override public boolean canDiscordLogin() { return true; }
        @Override public void waiting(String text) {
            FriendlyByteBuf buf = PacketByteBufs.create();
            buf.writeUtf(text, 256);
            hold(WAITING, buf);
        }
        @Override public void discordLogin(String clientId, String redirect, String state) {
            FriendlyByteBuf buf = PacketByteBufs.create();
            buf.writeUtf(clientId, 32);
            buf.writeUtf(redirect, 128);
            buf.writeUtf(state, 64);
            hold(DISCORD_LOGIN, buf);
        }
        private void hold(Identifier channel, FriendlyByteBuf buf) {
            Pending p = PENDING.get(h);
            if (p == null) return;
            p.held = true;
            p.sender.sendPacket(channel, buf);
        }
        @Override public void pass() {
            Pending p = PENDING.remove(h);
            if (p != null) p.done.complete(null);
        }
        @Override public void kick(String text) { h.disconnect(Component.literal(text)); }
    }

    static void init(AuthServer auth) {
        ServerLoginConnectionEvents.QUERY_START.register((handler, server, sender, synchronizer) -> {
            Pending p = new Pending(sender);
            PENDING.put(handler, p);
            synchronizer.waitFor(p.done);
            FriendlyByteBuf buf = PacketByteBufs.create();
            buf.writeByteArray(auth.begin(new Conn(handler)));
            sender.sendPacket(CHALLENGE, buf);
        });
        ServerLoginConnectionEvents.DISCONNECT.register((handler, server) -> {
            PENDING.remove(handler);
            auth.onDisconnect(new Conn(handler));
        });
        ServerTickEvents.END_SERVER_TICK.register(server -> PENDING.values().forEach(p -> {
            if (p.held && ++p.ticks % POLL_TICKS == 0) p.sender.sendPacket(POLL, PacketByteBufs.create());
        }));

        // Receivers run on the Netty thread; AuthServer runs on the server thread. Sizes capped: untrusted input.
        ServerLoginNetworking.registerGlobalReceiver(CHALLENGE, (server, handler, understood, buf, sync, sender) -> {
            if (!understood) { // vanilla client, or a Sabi Auth from before 0.5
                handler.disconnect(Component.literal(AuthServer.needMod()));
                return;
            }
            byte[] key = buf.readByteArray(256);
            String host = buf.readUtf(255);
            byte[] signature = buf.readByteArray(256);
            server.execute(() -> auth.onResponse(new Conn(handler), key, host, signature));
        });
        ServerLoginNetworking.registerGlobalReceiver(WAITING, (server, handler, understood, buf, sync, sender) -> {});
        ServerLoginNetworking.registerGlobalReceiver(DISCORD_LOGIN, (server, handler, understood, buf, sync, sender) -> {});
        ServerLoginNetworking.registerGlobalReceiver(POLL, (server, handler, understood, buf, sync, sender) -> {
            if (!buf.isReadable()) return; // nothing from Discord yet
            String state = buf.readUtf(64);
            String code = buf.readUtf(128);
            String verifier = buf.readUtf(128);
            server.execute(() -> auth.onDiscordCode(new Conn(handler), state, code, verifier, server));
        });
    }
}
*///?}
