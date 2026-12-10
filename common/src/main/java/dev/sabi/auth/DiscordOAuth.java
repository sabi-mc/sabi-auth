package dev.sabi.auth;

import com.google.gson.JsonParser;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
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

    /**
     * Discord id of the member who authorized; fails with {@link NotMember} or an IOException. Runs off-thread.
     * Plain HttpURLConnection, not java.net.http.HttpClient: that one opens an NIO selector, which on Windows fails
     * with a non-ASCII TEMP path (a Cyrillic user name) unless the JVM gets an extra flag.
     */
    CompletableFuture<String> memberId(String code, String verifier) {
        return CompletableFuture.supplyAsync(() -> {
            try {
                String form = "grant_type=authorization_code&code=" + enc(code) + "&redirect_uri=" + enc(redirect)
                        + "&client_id=" + enc(clientId) + "&code_verifier=" + enc(verifier);
                HttpURLConnection token = open(API + "/oauth2/token");
                token.setRequestMethod("POST");
                token.setDoOutput(true);
                token.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
                try (OutputStream out = token.getOutputStream()) {
                    out.write(form.getBytes(StandardCharsets.UTF_8));
                }
                String body = read(token);
                if (token.getResponseCode() != 200) throw new IOException("token exchange: HTTP " + token.getResponseCode() + " " + brief(body));
                String access = JsonParser.parseString(body).getAsJsonObject().get("access_token").getAsString();
                // One call answers both questions: are they in the guild, and who are they.
                HttpURLConnection member = open(API + "/users/@me/guilds/" + guild + "/member");
                member.setRequestProperty("Authorization", "Bearer " + access);
                body = read(member);
                int status = member.getResponseCode();
                if (status == 404 || status == 403) throw new NotMember();
                if (status != 200) throw new IOException("guild member: HTTP " + status);
                String id = JsonParser.parseString(body).getAsJsonObject().getAsJsonObject("user").get("id").getAsString();
                if (!id.matches("\\d{15,21}")) throw new IOException("odd user id");
                return id;
            } catch (IOException | RuntimeException e) {
                throw new CompletionException(e);
            }
        });
    }

    private static HttpURLConnection open(String url) throws IOException {
        HttpURLConnection c = (HttpURLConnection) URI.create(url).toURL().openConnection();
        c.setConnectTimeout(10_000);
        c.setReadTimeout(15_000);
        c.setRequestProperty("User-Agent", "DiscordBot (sabi-auth, 0.5)");
        return c;
    }

    /** The response body, error replies included; at most 64 KiB. */
    private static String read(HttpURLConnection c) throws IOException {
        InputStream in = c.getResponseCode() < 400 ? c.getInputStream() : c.getErrorStream();
        if (in == null) return "";
        try (in) {
            return new String(in.readNBytes(65536), StandardCharsets.UTF_8);
        }
    }

    /** Discord's error reply, short, for the log (it never contains the code or tokens). */
    private static String brief(String body) {
        return body == null ? "" : body.substring(0, Math.min(200, body.length()));
    }

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }
}
