package dev.sabi.auth;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.Arrays;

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
        assert "111".equals(new KeyStore(storeFile).discordOf("Newbie"));    // persisted

        // admin tools
        assert reloaded.unlink("Taras") && !reloaded.unlink("Taras");
        reloaded.register("Admin", pub);
        assert reloaded.check("Admin", pub, true) == OK && reloaded.discordOf("Admin") == null;

        System.out.println("SelfCheck OK");
    }
}
