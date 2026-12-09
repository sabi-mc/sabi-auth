package dev.sabi.auth.fabric;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import net.fabricmc.fabric.api.networking.v1.PacketSender;
import net.minecraft.client.Minecraft;
import net.minecraft.util.Util;

/**
 * Client side of "log in with Discord": opens Discord's own authorize page in the browser and catches its redirect
 * on 127.0.0.1 (nothing listens on other interfaces, nothing is reachable from outside), then hands the code to
 * the game server, which swaps it with its client secret. Never touches the Discord app, its token or its files.
 */
final class DiscordLoopback {
    private static HttpServer current;

    private DiscordLoopback() {}

    static synchronized void start(SabiAuthFabric.DiscordLogin login, PacketSender sender) {
        stop();
        URI redirect;
        try {
            redirect = URI.create(login.redirectUri());
        } catch (IllegalArgumentException e) {
            redirect = null;
        }
        // The server only picks the app, the port and the state; the page opened is always discord.com.
        if (redirect == null || !"http".equals(redirect.getScheme()) || !"127.0.0.1".equals(redirect.getHost())
                || redirect.getPort() < 1024 || !login.clientId().matches("\\d{15,21}")
                || !login.state().matches("[A-Za-z0-9_-]{16,64}")) {
            SabiAuthFabric.LOG.warn("Sabi Auth: ignoring a malformed Discord login request");
            return;
        }
        HttpServer server;
        try {
            server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), redirect.getPort()), 4);
        } catch (IOException e) {   // port taken: the code on the connect screen still works
            SabiAuthFabric.LOG.warn("Sabi Auth: can't listen on 127.0.0.1:{} for Discord: {}", redirect.getPort(), e.toString());
            return;
        }
        boolean[] retried = {false};
        server.createContext(redirect.getPath().isEmpty() ? "/" : redirect.getPath(), ex -> {
            Map<String, String> q = query(ex.getRequestURI().getRawQuery());
            if (!login.state().equals(q.get("state"))) {
                page(ex, 400, "Це посилання не від цього входу.");
                return;
            }
            String code = q.get("code");
            if (code == null) {
                String error = q.getOrDefault("error", "");
                if (!retried[0] && !error.equals("access_denied")) {   // prompt=none wasn't enough: ask properly
                    retried[0] = true;
                    ex.getResponseHeaders().add("Location", authorize(login, "consent").toString());
                    ex.sendResponseHeaders(302, -1);
                    ex.close();
                    return;
                }
                page(ex, 200, "Скасовано. Код для бота Sabi є на екрані гри.");
                stopSoon(server);
                return;
            }
            page(ex, 200, "Готово! Повертайся в гру.");
            Minecraft.getInstance().execute(() -> sender.sendPacket(new SabiAuthFabric.DiscordCode(login.state(), code)));
            stopSoon(server);
        });
        server.start();
        current = server;
        // The server gives up after 5 minutes; don't keep a port open longer than that.
        CompletableFuture.delayedExecutor(6, TimeUnit.MINUTES).execute(() -> stop(server));
        // prompt=none: whoever authorized Sabi before gets straight back without clicking anything.
        Util.getPlatform().openUri(authorize(login, "none"));
    }

    /** Joined the world or dropped the connection: the listener isn't needed any more. */
    static synchronized void stop() {
        if (current != null) {
            stopSoon(current);
            current = null;
        }
    }

    private static synchronized void stop(HttpServer server) {
        if (current == server) current = null;
        server.stop(0);
    }

    private static void stopSoon(HttpServer server) {   // stop() blocks; let the reply finish first
        CompletableFuture.runAsync(() -> server.stop(1));
    }

    private static URI authorize(SabiAuthFabric.DiscordLogin login, String prompt) {
        return URI.create("https://discord.com/oauth2/authorize?response_type=code"
                + "&client_id=" + login.clientId()
                + "&scope=" + enc("guilds.members.read")
                + "&redirect_uri=" + enc(login.redirectUri())
                + "&state=" + login.state()
                + "&prompt=" + prompt);
    }

    private static void page(HttpExchange ex, int status, String text) throws IOException {
        byte[] body = ("<!doctype html><meta charset=utf-8><title>Sabi Auth</title>"
                + "<body style=\"background:#16181d;color:#e8d6c8;font:20px sans-serif;display:grid;place-items:center;height:90vh\">"
                + "<p>" + text + "</p>").getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", "text/html; charset=utf-8");
        ex.sendResponseHeaders(status, body.length);
        try (OutputStream out = ex.getResponseBody()) {
            out.write(body);
        }
    }

    private static Map<String, String> query(String raw) {
        Map<String, String> q = new HashMap<>();
        if (raw == null) return q;
        for (String pair : raw.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0) q.put(URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8),
                    URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8));
        }
        return q;
    }

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }
}
