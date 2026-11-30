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

        // signature binds name and nonce
        byte[] nonce = SabiAuth.newNonce();
        byte[] sig = SabiAuth.sign(again.getPrivate(), "Taras", nonce);
        assert SabiAuth.verify(pub, "Taras", nonce, sig);
        assert !SabiAuth.verify(pub, "Bob", nonce, sig);
        assert !SabiAuth.verify(pub, "Taras", SabiAuth.newNonce(), sig);
        byte[] bad = sig.clone();
        bad[0] ^= 1;
        assert !SabiAuth.verify(pub, "Taras", nonce, bad);
        assert !SabiAuth.verify(new byte[]{1, 2, 3}, "Taras", nonce, sig);   // garbage key: false, no exception
        assert !SabiAuth.verify(pub, "Taras", new byte[5], sig);             // wrong nonce size

        // TOFU registry
        Path storeFile = dir.resolve("server/keys.properties");
        KeyStore store = new KeyStore(storeFile);
        byte[] otherPub = SabiAuth.loadOrCreateKey(dir.resolve("thief/key")).getPublic().getEncoded();
        assert SabiAuth.authenticate(store, "Taras", nonce, pub, bad, false) == BAD_SIGNATURE;
        assert SabiAuth.authenticate(store, "Taras", nonce, pub, sig, false) == REGISTERED;
        assert SabiAuth.authenticate(store, "Taras", nonce, pub, sig, false) == OK;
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

        // approval mode: new name and changed key both wait; approve checks the fingerprint; deny drops
        String fpPub = SabiAuth.fingerprint(pub), fpOther = SabiAuth.fingerprint(otherPub);
        assert fpPub.matches("[0-9a-f]{4}:[0-9a-f]{4}:[0-9a-f]{4}") && !fpPub.equals(fpOther);
        assert reloaded.check("Taras", otherPub, true) == OK;                 // registered key just passes
        assert reloaded.check("Taras", pub, true) == PENDING;                 // reinstalled game
        assert reloaded.check("Newbie", pub, true) == PENDING;                // first login
        assert reloaded.pending().equals(java.util.Map.of("newbie", fpPub, "taras", fpPub));
        assert new KeyStore(storeFile).pending().size() == 2;                 // persisted
        assert !reloaded.approve("Taras", fpOther);                           // approver saw another key
        assert !reloaded.approve("Nobody", null);
        assert reloaded.approve("Taras", fpPub);
        assert reloaded.check("Taras", pub, true) == OK;
        assert reloaded.check("Taras", otherPub, true) == PENDING;            // old key is gone now
        assert reloaded.deny("Taras") && !reloaded.deny("Taras");
        assert reloaded.deny("Newbie");
        assert reloaded.pending().isEmpty();

        System.out.println("SelfCheck OK");
    }
}
