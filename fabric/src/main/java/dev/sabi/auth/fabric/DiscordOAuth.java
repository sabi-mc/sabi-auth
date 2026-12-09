package dev.sabi.auth.fabric;

import com.google.gson.JsonParser;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Properties;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;

/**
 * Server side of "log in with Discord" (official OAuth2, authorization code flow with PKCE). The client catches the
 * code on its own 127.0.0.1 and passes it, with the PKCE verifier only it knows, over the game connection; here it
 * is swapped for the Discord id of whoever authorized, and only if they are a member of this server's guild.
 * <p>
 * PKCE means no client secret anywhere: any server can use the shared "Sabi" Discord app out of the box, talks to
 * Discord directly (nothing of ours in between), and can switch to its own app by setting discordClientId.
 */
final class DiscordOAuth {
    /** The public "Sabi" Discord app. Its id is not a secret; its redirect is registered for 127.0.0.1:53134. */
    static final String SABI_APP = "1577007734283440138";
    static final String DEFAULT_REDIRECT = "http://127.0.0.1:53134/sabiauth";
    private static final String API = "https://discord.com/api/v10";

    /** Authorized fine, but not on this server's Discord. */
    static final class NotMember extends IOException {
        NotMember() { super("not a member of the guild"); }
    }

    final String clientId, redirect, guild;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();

    private DiscordOAuth(String clientId, String redirect, String guild) {
        this.clientId = clientId;
        this.redirect = redirect;
        this.guild = guild;
    }

    /** Null (feature off) until the guild is set: it decides who may play, so there is no default. */
    static DiscordOAuth load(Properties cfg) {
        String id = cfg.getProperty("discordClientId", "").trim();
        String guild = cfg.getProperty("discordGuildId", "").trim();
        String redirect = cfg.getProperty("discordRedirect", "").trim();
        if (!guild.matches("\\d{15,21}")) return null;
        return new DiscordOAuth(id.matches("\\d{15,21}") ? id : SABI_APP, redirect.isEmpty() ? DEFAULT_REDIRECT : redirect, guild);
    }

    /** Discord id of the member who authorized; fails with {@link NotMember} or an IOException. */
    CompletableFuture<String> memberId(String code, String verifier) {
        String form = "grant_type=authorization_code&code=" + enc(code) + "&redirect_uri=" + enc(redirect)
                + "&client_id=" + enc(clientId) + "&code_verifier=" + enc(verifier);
        HttpRequest token = HttpRequest.newBuilder(URI.create(API + "/oauth2/token"))
                .timeout(Duration.ofSeconds(15))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("User-Agent", "DiscordBot (sabi-auth, 0.5)")
                .POST(HttpRequest.BodyPublishers.ofString(form))
                .build();
        return http.sendAsync(token, HttpResponse.BodyHandlers.ofString()).thenCompose(r -> {
            if (r.statusCode() != 200) throw new CompletionException(new IOException("token exchange: HTTP " + r.statusCode() + " " + brief(r.body())));
            String access = JsonParser.parseString(r.body()).getAsJsonObject().get("access_token").getAsString();
            // One call answers both questions: are they in the guild, and who are they.
            HttpRequest member = HttpRequest.newBuilder(URI.create(API + "/users/@me/guilds/" + guild + "/member"))
                    .timeout(Duration.ofSeconds(15))
                    .header("Authorization", "Bearer " + access)
                    .header("User-Agent", "DiscordBot (sabi-auth, 0.5)")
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

    /** Discord's error reply, short, for the log (it never contains the code or tokens). */
    private static String brief(String body) {
        return body == null ? "" : body.substring(0, Math.min(200, body.length()));
    }

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }
}
