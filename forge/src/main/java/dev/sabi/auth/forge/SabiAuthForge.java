package dev.sabi.auth.forge;

import dev.sabi.auth.AuthServer;
import dev.sabi.auth.mc.SabiAuthCommands;
import io.netty.buffer.Unpooled;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import net.minecraft.network.Connection;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.chat.Component;
import net.minecraft.resources.ResourceLocation;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.server.network.ServerLoginPacketListenerImpl;
import net.minecraftforge.common.MinecraftForge;
import net.minecraftforge.event.RegisterCommandsEvent;
import net.minecraftforge.event.TickEvent;
import net.minecraftforge.event.entity.player.PlayerEvent;
import net.minecraftforge.event.entity.player.PlayerNegotiationEvent;
import net.minecraftforge.fml.common.Mod;
import net.minecraftforge.fml.loading.FMLEnvironment;
import net.minecraftforge.fml.loading.FMLPaths;
import net.minecraftforge.network.ConnectionData;
import net.minecraftforge.network.LoginWrapper;
import net.minecraftforge.network.NetworkDirection;
import net.minecraftforge.network.NetworkEvent;
import net.minecraftforge.network.NetworkHooks;
import net.minecraftforge.network.NetworkRegistry;
import net.minecraftforge.server.ServerLifecycleHooks;
import org.apache.commons.lang3.tuple.Pair;

/**
 * Forge 1.20.1 layer. This version has no configuration phase, so the login is checked during Forge's login
 * negotiation: {@link PlayerNegotiationEvent} lets a mod hold the player until a future completes. Messages are
 * Forge login queries on one channel (first byte = type); all logic is in {@link AuthServer}.
 */
@Mod("sabiauth")
public final class SabiAuthForge {
    static final ResourceLocation CHANNEL = new ResourceLocation("sabiauth", "login_v2");
    // server -> client
    static final int CHALLENGE = 0, WAITING = 1, DISCORD_LOGIN = 2, PING = 3;
    // client -> server
    static final int RESPONSE = 0, ACK = 1, DISCORD_CODE = 2;

    /** Transaction ids of our queries: away from Forge's own, which count up from 0. */
    private static final AtomicInteger QUERY_ID = new AtomicInteger(0x5AB10000);
    /** Pings while a player waits for Discord: the connection drops after 30 s of silence. */
    private static final int PING_TICKS = 200;

    static final class Pending {
        final String name;
        final CompletableFuture<Void> done = new CompletableFuture<>();
        boolean challenged;
        volatile boolean held;   // waiting for Discord: the mixin keeps vanilla's 30 s login limit off
        int ticks;
        Pending(String name) { this.name = name; }
    }

    /** Logins Sabi Auth is negotiating, by connection. Read by the mixin. */
    public static final Map<Connection, Pending> PENDING = new ConcurrentHashMap<>();

    public static boolean isHeld(Connection c) {
        Pending p = PENDING.get(c);
        return p != null && p.held;
    }

    /** One logging-in player; equal for the same connection, which is what AuthServer keys on. */
    record Conn(Connection c, String name) implements AuthServer.Connection {
        @Override public String ip() {
            SocketAddress a = c.getRemoteAddress();
            return a instanceof InetSocketAddress in && in.getAddress() != null ? in.getAddress().getHostAddress() : String.valueOf(a);
        }
        @Override public boolean canWait() { return true; }          // the client has our channel, or it wasn't challenged
        @Override public boolean canDiscordLogin() { return true; }
        @Override public void waiting(String text) {
            Pending p = PENDING.get(c);
            if (p != null) p.held = true;
            send(c, WAITING, b -> b.writeUtf(text, 256));
        }
        @Override public void discordLogin(String clientId, String redirect, String state) {
            send(c, DISCORD_LOGIN, b -> b.writeUtf(clientId, 32).writeUtf(redirect, 128).writeUtf(state, 64));
        }
        @Override public void pass() { finish(c); }
        @Override public void kick(String text) {
            if (c.getPacketListener() instanceof ServerLoginPacketListenerImpl login) login.disconnect(Component.literal(text));
            else c.disconnect(Component.literal(text));
            // Not finish(c): a completed future would let the negotiation through. The tick drops it once closed.
        }
    }

    static AuthServer auth;

    public SabiAuthForge() {
        // Also on clients: the integrated server (singleplayer/LAN) authenticates the same way.
        try {
            auth = new AuthServer(FMLPaths.CONFIGDIR.get().resolve("sabiauth"));
        } catch (IOException e) {
            throw new UncheckedIOException("Sabi Auth: can't read config or key store", e);
        }
        // Missing is accepted on both sides: a client without the mod gets our "install Sabi Auth" message
        // instead of Forge's channel list, and the client mod does nothing on servers without it.
        NetworkRegistry.ChannelBuilder.named(CHANNEL).networkProtocolVersion(() -> "1")
                .clientAcceptedVersions(NetworkRegistry.acceptMissingOr("1"))
                .serverAcceptedVersions(NetworkRegistry.acceptMissingOr("1"))
                .eventNetworkChannel().addListener(SabiAuthForge::onPacket);
        MinecraftForge.EVENT_BUS.addListener(SabiAuthForge::negotiate);
        MinecraftForge.EVENT_BUS.addListener(SabiAuthForge::tick);
        MinecraftForge.EVENT_BUS.addListener(SabiAuthForge::loggedIn);
        MinecraftForge.EVENT_BUS.addListener(SabiAuthForge::commands);
        if (FMLEnvironment.dist.isClient()) SabiAuthForgeClient.init();
    }

    /** Sends a login query, wrapped the way Forge wraps its own so the client's reply comes back to this channel. */
    static void send(Connection c, int type, Consumer<FriendlyByteBuf> body) {
        FriendlyByteBuf data = new FriendlyByteBuf(Unpooled.buffer());
        data.writeByte(type);
        body.accept(data);
        FriendlyByteBuf wrapped = new FriendlyByteBuf(Unpooled.buffer());
        wrapped.writeResourceLocation(CHANNEL);
        wrapped.writeVarInt(data.readableBytes());
        wrapped.writeBytes(data);
        c.send(NetworkDirection.LOGIN_TO_CLIENT.buildPacket(Pair.of(wrapped, QUERY_ID.getAndIncrement()), LoginWrapper.WRAPPER).getThis());
    }

    private static void finish(Connection c) {
        Pending p = PENDING.remove(c);
        if (p != null) p.done.complete(null);
    }

    private static void negotiate(PlayerNegotiationEvent event) {
        Pending p = new Pending(event.getProfile().getName());
        PENDING.put(event.getConnection(), p);
        event.enqueueWork(p.done);
    }

    private static void tick(TickEvent.ServerTickEvent event) {
        if (event.phase != TickEvent.Phase.END) return;
        PENDING.forEach((c, p) -> {
            Conn conn = new Conn(c, p.name);
            if (!c.isConnected()) {
                auth.onDisconnect(conn);
                finish(c);
            } else if (!p.challenged) {
                // Wait for Forge to learn the client's channels (its mod list reply), then challenge or turn away.
                if (NetworkHooks.isVanillaConnection(c)) {
                    conn.kick(AuthServer.needMod());
                    return;
                }
                ConnectionData data = NetworkHooks.getConnectionData(c);
                if (!c.isMemoryConnection()) {
                    if (data == null) return;
                    if (!data.getChannels().containsKey(CHANNEL)) {
                        conn.kick(AuthServer.needMod());
                        return;
                    }
                }
                p.challenged = true;
                byte[] nonce = auth.begin(conn);
                send(c, CHALLENGE, b -> b.writeByteArray(nonce));
            } else if (p.held && ++p.ticks % PING_TICKS == 0) {
                send(c, PING, b -> {});
            }
        });
        auth.tick();
    }

    /** Replies arrive on the Netty thread; AuthServer runs on the server thread. */
    private static void onPacket(NetworkEvent event) {
        if (!(event instanceof NetworkEvent.LoginPayloadEvent) || event.getPayload() == null) return;
        NetworkEvent.Context ctx = event.getSource().get();
        ctx.setPacketHandled(true);
        FriendlyByteBuf buf = event.getPayload();
        if (ctx.getDirection() == NetworkDirection.LOGIN_TO_CLIENT) {
            SabiAuthForgeClient.handle(buf, ctx);
            return;
        }
        Connection c = ctx.getNetworkManager();
        MinecraftServer server = ServerLifecycleHooks.getCurrentServer();
        try {   // untrusted input: size-capped, and a malformed packet ends the connection
            switch (buf.readByte()) {
                case RESPONSE -> {
                    byte[] key = buf.readByteArray(256);
                    String host = buf.readUtf(255);
                    byte[] signature = buf.readByteArray(256);
                    server.execute(() -> {
                        Pending p = PENDING.get(c);
                        if (p != null) auth.onResponse(new Conn(c, p.name), key, host, signature);
                    });
                }
                case DISCORD_CODE -> {
                    String state = buf.readUtf(64), code = buf.readUtf(128), verifier = buf.readUtf(128);
                    server.execute(() -> {
                        Pending p = PENDING.get(c);
                        if (p != null) auth.onDiscordCode(new Conn(c, p.name), state, code, verifier, server);
                    });
                }
                default -> {}   // ACK
            }
        } catch (RuntimeException e) {
            c.disconnect(Component.literal("Sabi Auth: bad packet."));
        }
    }

    private static void loggedIn(PlayerEvent.PlayerLoggedInEvent event) {
        if (!(event.getEntity() instanceof ServerPlayer player)) return;
        String code = auth.linkCode(player.getGameProfile().getName());
        if (code != null) player.sendSystemMessage(SabiAuthCommands.linkMessage(code));
    }

    private static void commands(RegisterCommandsEvent event) {
        SabiAuthCommands.register(event.getDispatcher(), auth);
    }
}
