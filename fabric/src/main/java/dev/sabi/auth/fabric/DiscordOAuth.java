package dev.sabi.auth.fabric;

import com.google.gson.JsonParser;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Base64;
import java.util.Properties;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;

/**
 * Server side of "log in with Discord" (official OAuth2, authorization code flow). The client catches the code on
 * its own 127.0.0.1 and passes it over the game connection; here it is swapped for the Discord id of whoever
 * authorized, and only if they are a member of our guild. The client secret exists only on the server.
 */
final class DiscordOAuth {
    static final String DEFAULT_REDIRECT = "http://127.0.0.1:53134/sabiauth";
    private static final String API = "https://discord.com/api/v10";

    /** Authorized fine, but not on our Discord server. */
    static final class NotMember extends IOException {
        NotMember() { super("not a member of the guild"); }
    }

    final String clientId, redirect, guild;
    private final String secret;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();

    private DiscordOAuth(String clientId, String redirect, String guild, String secret) {
        this.clientId = clientId;
        this.redirect = redirect;
        this.guild = guild;
        this.secret = secret;
    }

    /** Null (feature off) unless the client id, guild and the secret file are all there. */
    static DiscordOAuth load(Properties cfg, Path secretFile) throws IOException {
        String id = cfg.getProperty("discordClientId", "").trim();
        String guild = cfg.getProperty("discordGuildId", "").trim();
        String redirect = cfg.getProperty("discordRedirect", DEFAULT_REDIRECT).trim();
        if (!id.matches("\\d{15,21}") || !guild.matches("\\d{15,21}") || !Files.exists(secretFile)) return null;
        String secret = Files.readString(secretFile).trim();
        return secret.isEmpty() ? null : new DiscordOAuth(id, redirect, guild, secret);
    }

    /** Discord id of the member who authorized; fails with {@link NotMember} or an IOException. */
    CompletableFuture<String> memberId(String code) {
        String form = "grant_type=authorization_code&code=" + enc(code) + "&redirect_uri=" + enc(redirect);
        String basic = Base64.getEncoder().encodeToString((clientId + ":" + secret).getBytes(StandardCharsets.UTF_8));
        HttpRequest token = HttpRequest.newBuilder(URI.create(API + "/oauth2/token"))
                .timeout(Duration.ofSeconds(15))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("Authorization", "Basic " + basic)
                .header("User-Agent", "DiscordBot (sabi-auth, 0.4)")
                .POST(HttpRequest.BodyPublishers.ofString(form))
                .build();
        return http.sendAsync(token, HttpResponse.BodyHandlers.ofString()).thenCompose(r -> {
            if (r.statusCode() != 200) throw new CompletionException(new IOException("token exchange: HTTP " + r.statusCode()));
            String access = JsonParser.parseString(r.body()).getAsJsonObject().get("access_token").getAsString();
            // One call answers both questions: are they in the guild, and who are they.
            HttpRequest member = HttpRequest.newBuilder(URI.create(API + "/users/@me/guilds/" + guild + "/member"))
                    .timeout(Duration.ofSeconds(15))
                    .header("Authorization", "Bearer " + access)
                    .header("User-Agent", "DiscordBot (sabi-auth, 0.4)")
                    .GET()
                    .build();
            return http.sendAsync(member, HttpResponse.BodyHandlers.ofString());
        }).thenApply(r -> {
            if (r.statusCode() == 404 || r.statusCode() == 403) throw new CompletionException(new NotMember());
            if (r.statusCode() != 200) throw new CompletionException(new IOException("guild member: HTTP " + r.statusCode()));
            String id = JsonParser.parseString(r.body()).getAsJsonObject().getAsJsonObject("user").get("id").getAsString();
            if (!id.matches("\\d{15,21}")) throw new CompletionException(new IOException("odd user id"));
            return id;
        });
    }

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }
}
