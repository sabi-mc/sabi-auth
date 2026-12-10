package dev.sabi.auth;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * Client side of "log in with Discord": opens Discord's own authorize page in the browser and catches its redirect
 * on 127.0.0.1 (nothing listens on other interfaces, nothing is reachable from outside), then hands the code to
 * the game server, which swaps it (PKCE, no secret anywhere). Never touches the Discord app, its token or its files.
 * No Minecraft classes: the loader layer passes how to open the browser and how to send the code.
 * <p>
 * A plain blocking ServerSocket, not com.sun.net.httpserver: that one opens an NIO selector, which on Windows
 * fails with a non-ASCII TEMP path (a Cyrillic user name) unless the JVM gets an extra flag.
 */
public final class DiscordLoopback {
    /** Sends the caught code to the game server (the loader layer picks the thread). */
    public interface CodeSink { void send(String state, String code, String verifier); }

    private record Login(String clientId, String redirectUri, String state) {}

    private static final SecureRandom RANDOM = new SecureRandom();
    private static ServerSocket current;

    private DiscordLoopback() {}

    /** The server's discord_login: open Discord's authorize page and wait for its redirect. */
    public static synchronized void start(String clientId, String redirectUri, String state, String host,
                                          Consumer<URI> openBrowser, CodeSink sink) {
        stop();
        Login login = new Login(clientId, redirectUri, state);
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
            AuthServer.LOG.warn("Sabi Auth: ignoring a malformed Discord login request");
            return;
        }
        ServerSocket socket;
        try {
            // Exactly 127.0.0.1, as in the redirect: getLoopbackAddress() is ::1 when IPv6 is preferred (NeoForge does).
            socket = new ServerSocket(redirect.getPort(), 4, InetAddress.getByAddress(new byte[] {127, 0, 0, 1}));
        } catch (IOException e) {   // port taken: the code on the connect screen still works
            AuthServer.LOG.warn("Sabi Auth: can't listen on 127.0.0.1:{} for Discord: {}", redirect.getPort(), e.toString());
            return;
        }
        current = socket;
        // PKCE: only this client knows the verifier; Discord gets its hash now and the server sends the verifier
        // with the code. It replaces a client secret, so no server needs one.
        // It ends with a hash of the server address, so the server can tell a login made for another server.
        byte[] raw = new byte[24];
        RANDOM.nextBytes(raw);
        String verifier = Base64.getUrlEncoder().withoutPadding().encodeToString(raw) + "." + SabiAuth.hostTag(host);
        String challenge;
        try {
            challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
                    MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
        String path = redirect.getPath().isEmpty() ? "/" : redirect.getPath();
        Thread thread = new Thread(() -> serve(socket, path, login, challenge, verifier, sink), "sabiauth-discord");
        thread.setDaemon(true);
        thread.start();
        // The server gives up after 5 minutes; don't keep a port open longer than that.
        CompletableFuture.delayedExecutor(6, TimeUnit.MINUTES).execute(() -> close(socket));
        // prompt=none: whoever authorized Sabi before gets straight back without clicking anything.
        openBrowser.accept(authorize(login, challenge, "none"));
    }

    /** Joined the world or dropped the connection: the listener isn't needed any more. */
    public static synchronized void stop() {
        if (current != null) close(current);
    }

    private static synchronized void close(ServerSocket socket) {
        if (current == socket) current = null;
        try {
            socket.close();
        } catch (IOException ignored) {
            // closing anyway
        }
    }

    /** Answers browser requests until the redirect with a code (or a cancel) arrives, or the socket is closed. */
    private static void serve(ServerSocket socket, String path, Login login,
                              String challenge, String verifier, CodeSink sink) {
        boolean retried = false;
        while (!socket.isClosed()) {
            try (Socket s = socket.accept()) {
                s.setSoTimeout(5000);
                BufferedReader in = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.US_ASCII));
                String line = in.readLine();                       // "GET /sabiauth?code=…&state=… HTTP/1.1"
                String[] parts = line == null ? new String[0] : line.split(" ");
                if (parts.length < 2 || !parts[0].equals("GET")) continue;
                URI target = URI.create(parts[1]);
                if (!path.equals(target.getRawPath())) {           // favicon and the like
                    reply(s.getOutputStream(), "404 Not Found", null, "");
                    continue;
                }
                Map<String, String> q = query(target.getRawQuery());
                if (!login.state().equals(q.get("state"))) {
                    reply(s.getOutputStream(), "400 Bad Request", null, "This link is not from this login.<br>Це посилання не від цього входу.");
                    continue;
                }
                String code = q.get("code");
                if (code == null) {
                    if (!retried && !"access_denied".equals(q.get("error"))) {   // prompt=none wasn't enough: ask properly
                        retried = true;
                        reply(s.getOutputStream(), "302 Found", authorize(login, challenge, "consent").toString(), "");
                        continue;
                    }
                    reply(s.getOutputStream(), "200 OK", null, "Cancelled. Give the code from the game screen to the server's bot or ask an admin.<br>"
                            + "Скасовано. Можна ввести код з екрана гри боту сервера або попросити адміна.");
                } else {
                    reply(s.getOutputStream(), "200 OK", null, "Done! Go back to the game.<br>Готово! Повертайся в гру.");
                    sink.send(login.state(), code, verifier);
                }
                close(socket);
            } catch (IOException | IllegalArgumentException e) {
                if (socket.isClosed()) return;   // stop() or timeout
                AuthServer.LOG.debug("Sabi Auth: bad request on the Discord listener: {}", e.toString());
            }
        }
    }

    private static URI authorize(Login login, String challenge, String prompt) {
        return URI.create("https://discord.com/oauth2/authorize?response_type=code"
                + "&client_id=" + login.clientId()
                + "&scope=" + enc("guilds.members.read")
                + "&redirect_uri=" + enc(login.redirectUri())
                + "&state=" + login.state()
                + "&code_challenge=" + challenge + "&code_challenge_method=S256"
                + "&prompt=" + prompt);
    }

    private static void reply(OutputStream out, String status, String location, String text) throws IOException {
        byte[] body = text.isEmpty() ? new byte[0] : ("<!doctype html><meta charset=utf-8><title>Sabi Auth</title>"
                + "<body style=\"background:#16181d;color:#e8d6c8;font:20px sans-serif;display:grid;place-items:center;height:90vh\">"
                + "<p>" + text + "</p>").getBytes(StandardCharsets.UTF_8);
        String head = "HTTP/1.1 " + status + "\r\n"
                + (location != null ? "Location: " + location + "\r\n" : "")
                + "Content-Type: text/html; charset=utf-8\r\nContent-Length: " + body.length + "\r\nConnection: close\r\n\r\n";
        out.write(head.getBytes(StandardCharsets.US_ASCII));
        out.write(body);
        out.flush();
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
