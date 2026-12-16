package dev.sabi.auth;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static dev.sabi.auth.SabiAuth.Result.*;

/** Run with -ea. Fails loudly if the auth logic breaks. */
public final class SelfCheck {
    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("sabiauth");

        // client key persists across restarts
        KeyPair me = SabiAuth.loadOrCreateKey(dir.resolve("client/key"));
        KeyPair again = SabiAuth.loadOrCreateKey(dir.resolve("client/key"));
        assert Arrays.equals(me.getPublic().getEncoded(), again.getPublic().getEncoded());
        byte[] pub = me.getPublic().getEncoded();

        // signature binds name, server address and nonce
        String h = "play.sabi.example";
        byte[] nonce = SabiAuth.newNonce();
        byte[] sig = SabiAuth.sign(again.getPrivate(), "Taras", h, nonce);
        assert SabiAuth.verify(pub, "Taras", h, nonce, sig);
        assert !SabiAuth.verify(pub, "Bob", h, nonce, sig);
        assert !SabiAuth.verify(pub, "Taras", "evil.example", nonce, sig);   // relayed through another server
        assert !SabiAuth.verify(pub, "Taras", h, SabiAuth.newNonce(), sig);
        byte[] bad = sig.clone();
        bad[0] ^= 1;
        assert !SabiAuth.verify(pub, "Taras", h, nonce, bad);
        assert !SabiAuth.verify(new byte[]{1, 2, 3}, "Taras", h, nonce, sig);   // garbage key: false, no exception
        assert !SabiAuth.verify(pub, "Taras", h, new byte[5], sig);             // wrong nonce size

        // addresses: what the player typed and what the admin wrote compare equal
        assert SabiAuth.host(" Play.Sabi.Example:25565 ").equals(h) && SabiAuth.host("play.sabi.example.").equals(h);
        assert SabiAuth.host("1.2.3.4").equals("1.2.3.4") && SabiAuth.host("[::1]:25565").equals("::1");
        assert SabiAuth.host("::1").equals("::1") && SabiAuth.host("").isEmpty();
        assert SabiAuth.hostTag(h).matches("[A-Za-z0-9_-]{43}") && !SabiAuth.hostTag(h).equals(SabiAuth.hostTag("evil.example"));

        // TOFU registry
        Path storeFile = dir.resolve("server/keys.properties");
        KeyStore store = new KeyStore(storeFile);
        byte[] otherPub = SabiAuth.loadOrCreateKey(dir.resolve("thief/key")).getPublic().getEncoded();
        assert SabiAuth.authenticate(store, "Taras", h, nonce, pub, bad, false) == BAD_SIGNATURE;
        assert SabiAuth.authenticate(store, "Taras", h, nonce, pub, sig, false) == REGISTERED;
        assert SabiAuth.authenticate(store, "Taras", h, nonce, pub, sig, false) == OK;
        assert store.check("taras", otherPub, false) == KEY_MISMATCH;          // case-insensitive name

        // persisted, and reset lets a new key in
        KeyStore reloaded = new KeyStore(storeFile);
        assert reloaded.check("Taras", pub, false) == OK;
        assert reloaded.reset("TARAS");
        assert !reloaded.reset("TARAS");
        assert reloaded.check("Taras", otherPub, false) == REGISTERED;

        // ban: key refused under its name and any other, survives reset and reload; unban restores
        assert !reloaded.ban("Nobody");
        assert reloaded.ban("Taras");
        assert reloaded.check("Taras", otherPub, false) == BANNED;
        assert reloaded.check("Alt", otherPub, true) == BANNED;              // banned beats pending too
        assert reloaded.check("Taras", pub, false) == KEY_MISMATCH;           // name stays bound to banned key
        assert new KeyStore(storeFile).check("Taras", otherPub, false) == BANNED;
        assert reloaded.unban("Taras");
        assert !reloaded.unban("Taras");
        assert reloaded.check("Taras", otherPub, false) == OK;

        // Discord mode. Taras: has key otherPub, no Discord owner (an old player).
        String fp = SabiAuth.fingerprint(pub);
        assert fp.matches("[0-9a-f]{4}:[0-9a-f]{4}:[0-9a-f]{4}") && !fp.equals(SabiAuth.fingerprint(otherPub));
        assert reloaded.check("Taras", otherPub, true) == OK;                 // known key: no code, just in
        assert reloaded.check("Taras", pub, true) == NEEDS_LINK;              // unknown key needs a code...
        assert reloaded.check("Newbie", pub, true) == NEEDS_LINK;
        assert new KeyStore(storeFile).check("Taras", otherPub, true) == OK;  // ...and nothing was stored

        // new player: the code entered in Discord registers the key and makes the name theirs
        assert reloaded.enroll("Newbie", pub, "111") == KeyStore.Link.OK;
        assert reloaded.check("newbie", pub, true) == OK && "111".equals(reloaded.discordOf("NEWBIE"));
        assert reloaded.enroll("Newbie", otherPub, "222") == KeyStore.Link.OTHER_OWNER;   // someone else's Discord
        assert reloaded.check("Newbie", otherPub, true) == NEEDS_LINK;
        assert reloaded.enroll("Newbie", otherPub, "111") == KeyStore.Link.OK;            // owner reinstalled
        assert reloaded.check("Newbie", otherPub, true) == OK && reloaded.check("Newbie", pub, true) == NEEDS_LINK;

        // old player without an owner: a fresh key can't claim the name, only a link from the game can
        assert reloaded.enroll("Taras", pub, "222") == KeyStore.Link.NEEDS_OLD_KEY;
        assert reloaded.check("Taras", otherPub, true) == OK;
        assert reloaded.link("Taras", "333") == KeyStore.Link.OK;
        assert reloaded.link("Taras", "444") == KeyStore.Link.OTHER_OWNER;
        assert reloaded.enroll("Taras", pub, "333") == KeyStore.Link.OK;     // now the owner can add a new key
        assert reloaded.check("Taras", pub, true) == OK;
        assert reloaded.daysSinceCheck("Taras") == 0 && reloaded.daysSinceCheck("Nobody") == Long.MAX_VALUE;
        assert "111".equals(new KeyStore(storeFile).discordOf("Newbie"));    // persisted

        // admin tools
        assert reloaded.unlink("Taras") && !reloaded.unlink("Taras");
        reloaded.register("Admin", pub);
        assert reloaded.check("Admin", pub, true) == OK && reloaded.discordOf("Admin") == null;

        // ban hits the Discord owner too: a fresh key under a new name can't get in with that account
        assert reloaded.ban("Newbie");
        assert reloaded.check("Newbie", otherPub, true) == BANNED;
        assert reloaded.enroll("Alt2", SabiAuth.loadOrCreateKey(dir.resolve("alt2/key")).getPublic().getEncoded(), "111") == KeyStore.Link.BANNED;
        assert reloaded.link("Admin", "111") == KeyStore.Link.BANNED && reloaded.discordOf("Admin") == null;
        assert reloaded.unban("Newbie") && !reloaded.unban("Newbie");
        assert reloaded.check("Newbie", otherPub, true) == OK;
        assert reloaded.reset("Taras") && !reloaded.ban("Taras");   // no key, no owner: nothing to ban

        // addresses learned on first use: public ones only
        for (String local : new String[] {"localhost", "127.0.0.1", "192.168.0.9", "10.1.2.3", "172.20.0.1", "100.101.102.103",
                "::1", "fd7a:115c::1", "homeserver", "pc.lan"}) assert AuthServer.isLocal(local) : local;
        for (String pub2 : new String[] {"play.example.com", "203.0.113.7", "100.200.1.1", "172.32.0.1", "2001:db8::1"})
            assert !AuthServer.isLocal(pub2) : pub2;

        authServer(dir.resolve("mc"), me);
        System.out.println("SelfCheck OK");
    }

    /** A fake connection that records what the server did to it. */
    static final class Fake implements AuthServer.Connection {
        final String name;
        final List<String> log = new ArrayList<>();
        Fake(String name) { this.name = name; }
        @Override public String name() { return name; }
        @Override public String ip() { return "10.0.0.1"; }
        @Override public boolean canWait() { return true; }
        boolean oneClick = true;
        @Override public boolean canDiscordLogin() { return oneClick; }
        @Override public void waiting(String text) { log.add("wait " + text); }
        @Override public void discordLogin(String clientId, String redirect, String state) { log.add("discord " + state); }
        @Override public void pass() { log.add("pass"); }
        @Override public void kick(String text) { log.add("kick " + text); }
        String last() { return log.isEmpty() ? "" : log.get(log.size() - 1); }
    }

    static void login(AuthServer srv, Fake c, KeyPair key, String host) {
        byte[] nonce = srv.begin(c);
        srv.onResponse(c, key.getPublic().getEncoded(), host, SabiAuth.sign(key.getPrivate(), c.name(), SabiAuth.host(host), nonce));
    }

    /** {@code server}: the Minecraft server's folder (ops.json); the mod's config lives in config/sabiauth. */
    static void authServer(Path server, KeyPair key) throws Exception {
        Path dir = server.resolve("config/sabiauth");
        Files.createDirectories(dir);
        Files.writeString(server.resolve("ops.json"), "[{\"uuid\":\"x\",\"name\":\"Dave\",\"level\":4}]");
        // Erin: linked before 0.9, so no record of when Discord last vouched for her
        KeyPair erinKey = SabiAuth.loadOrCreateKey(dir.resolve("erin.key"));
        Files.writeString(dir.resolve("keys.properties"), "erin=" + java.util.Base64.getEncoder().encodeToString(
                erinKey.getPublic().getEncoded()) + "\ndiscord.erin=999999999999999999\n");
        AuthServer srv = new AuthServer(dir);
        Fake a = new Fake("Alice");
        login(srv, a, key, "192.168.0.9:25565");
        assert a.last().equals("pass") && srv.config().contains("serverAddresses=;");   // TOFU; a LAN address isn't learned
        a = new Fake("Alice");
        login(srv, a, key, "play.example.com:25565");
        assert a.last().equals("pass") && srv.config().contains("serverAddresses=play.example.com;") : srv.config();
        srv.setConfig("serverAddresses", "default", "test");
        Fake replay = new Fake("Alice");
        srv.onResponse(replay, key.getPublic().getEncoded(), "x", new byte[64]);   // no challenge sent: refused
        assert replay.last().startsWith("kick");

        // config: validated, saved, applied
        try { srv.setConfig("requireDiscord", "maybe", "test"); assert false; } catch (IllegalArgumentException expected) {}
        try { srv.setConfig("nope", "1", "test"); assert false; } catch (IllegalArgumentException expected) {}
        assert srv.setConfig("serverAddresses", "Play.Example.com", "test").contains("serverAddresses=play.example.com;");

        // relay: signed for another address
        Fake relayed = new Fake("Alice");
        login(srv, relayed, key, "evil.example");
        assert relayed.last().startsWith("kick") && relayed.last().contains("evil.example");
        assert relayed.last().contains("not for this server");                       // English by default
        assert srv.setConfig("language", "uk", "test").contains("language=uk;");
        Fake relayedUk = new Fake("Alice");
        login(srv, relayedUk, key, "evil.example");
        assert relayedUk.last().contains("а не для цього сервера") : relayedUk.log;
        srv.setConfig("language", "en", "test");
        Fake direct = new Fake("Alice");
        login(srv, direct, key, "play.example.com");
        assert direct.last().equals("pass");

        // Discord mode without the bot: a new key waits for an admin, no /link anywhere
        srv.setConfig("requireDiscord", "true", "test");
        KeyPair bobKey = SabiAuth.loadOrCreateKey(dir.resolve("bob.key"));
        Fake bob0 = new Fake("Bob");
        login(srv, bob0, bobKey, "play.example.com");
        assert bob0.last().equals("wait ask an admin to let you in: /sabiauth approve Bob") : bob0.log;
        srv.onDisconnect(bob0);
        assert srv.pending().equals("Pending:") && srv.linkCode("Alice") == null;

        // with the bot: a new key waits with a code; the bot's redeem lets it in
        assert srv.setConfig("discordBot", "true", "test").contains("discordBot=true;");
        assert srv.linkCode("Alice") != null;                             // old player: chat code for the bot
        Fake bob = new Fake("Bob");
        login(srv, bob, bobKey, "play.example.com");
        assert bob.last().startsWith("wait Code: ");
        String code = srv.pending().replaceAll(".*Bob=(\\d{6});.*", "$1");
        assert code.matches("\\d{6}") : srv.pending();
        assert srv.redeem("000000".equals(code) ? "000001" : "000000", "123456789012345678").equals("ERR bad-code");
        assert srv.redeem(code, "123456789012345678").equals("OK joined Bob") && bob.last().equals("pass");
        assert srv.pending().equals("Pending:");

        // banned Bob can't come back under a new name with the same Discord account
        assert srv.ban("Bob");
        Fake bobby = new Fake("Bobby");
        login(srv, bobby, SabiAuth.loadOrCreateKey(dir.resolve("bobby.key")), "play.example.com");
        String bobbyCode = srv.pending().replaceAll(".*Bobby=(\\d{6});.*", "$1");
        assert srv.redeem(bobbyCode, "123456789012345678").equals("ERR banned Bobby") : srv.pending();
        srv.onDisconnect(bobby);
        Fake bobBanned = new Fake("Bob");
        login(srv, bobBanned, bobKey, "play.example.com");
        assert bobBanned.last().startsWith("kick You're banned") : bobBanned.log;
        assert srv.unban("Bob");

        // an operator's name nobody owns yet: Discord can't claim it, only an admin
        KeyPair daveKey = SabiAuth.loadOrCreateKey(dir.resolve("dave.key"));
        Fake dave = new Fake("Dave");
        login(srv, dave, daveKey, "play.example.com");
        assert dave.last().startsWith("wait This name is a server operator's") : dave.log;
        String daveCode = srv.pending().replaceAll(".*Dave=(\\d{6});.*", "$1");
        assert srv.redeem(daveCode, "123456789012345679").equals("ERR admin-only Dave");
        assert srv.approve("Dave") && dave.last().equals("pass");

        // one-click: a Discord login made for another server is refused before any request to Discord
        srv.setConfig("discordGuildId", "123456789012345678", "test");
        KeyPair carolKey = SabiAuth.loadOrCreateKey(dir.resolve("carol.key"));
        Fake carol = new Fake("Carol");
        login(srv, carol, carolKey, "play.example.com");
        String state = carol.last().substring("discord ".length());
        srv.onDiscordCode(carol, state, "abc", "x".repeat(32) + "." + SabiAuth.hostTag("evil.example"), Runnable::run);
        assert carol.last().startsWith("kick") : carol.log;
        assert srv.pending().equals("Pending:");

        // linked players: Discord re-checks membership every discordRecheckDays (Bob: checked today; Erin: never)
        Fake bobAgain = new Fake("Bob");
        login(srv, bobAgain, bobKey, "play.example.com");
        assert bobAgain.last().equals("pass") : bobAgain.log;
        // with no room for new keys, a known one still gets its re-check (a flood of fake keys can't lock it out)
        assert srv.setConfig("maxWaiting", "0", "test").contains("maxWaiting=0;");
        Fake mallory = new Fake("Mallory");
        login(srv, mallory, SabiAuth.loadOrCreateKey(dir.resolve("mallory.key")), "play.example.com");
        assert mallory.last().startsWith("kick Too many logins") : mallory.log;
        Fake erin = new Fake("Erin");
        login(srv, erin, erinKey, "play.example.com");
        assert erin.log.get(0).startsWith("wait Checking in your browser") && erin.last().startsWith("discord ") : erin.log;
        srv.setConfig("maxWaiting", "20", "test");
        srv.onDisconnect(erin);
        srv.setConfig("discordRecheckDays", "0", "test");
        Fake erinOff = new Fake("Erin");
        login(srv, erinOff, erinKey, "play.example.com");
        assert erinOff.last().equals("pass") : erinOff.log;

        // old player (Alice: key, no Discord) links once in the browser on the connect screen
        Fake alice = new Fake("Alice");
        login(srv, alice, key, "play.example.com");
        assert alice.log.get(0).startsWith("wait Link your name to Discord") && alice.last().startsWith("discord ") : alice.log;
        assert srv.pending().contains(" Alice=");
        assert srv.approve("Alice") && alice.last().equals("pass");       // admin override still works
        Fake aliceOldClient = new Fake("Alice");
        aliceOldClient.oneClick = false;
        login(srv, aliceOldClient, key, "play.example.com");
        assert aliceOldClient.last().equals("pass");                      // a client without one-click joins as before
        Fake thief = new Fake("Alice");
        login(srv, thief, carolKey, "play.example.com");
        assert thief.last().startsWith("kick") && thief.last().contains("Join once from your old game") : thief.log;
    }
}
