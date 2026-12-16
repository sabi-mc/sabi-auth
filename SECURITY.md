# Security

Sabi Auth decides who may join a server, so holes in it matter.

## Reporting a vulnerability

**Please don't open a public issue.** Use [Report a vulnerability](https://github.com/sabi-mc/sabi-auth/security/advisories/new)
(GitHub's private reporting): only the maintainers see it until a fix is out.

Helpful to include: the loader and Minecraft version, the Sabi Auth version, what an attacker can do, and the steps
to reproduce it. You'll get an answer within a few days; the fix ships as a new release, and you're credited in its
notes unless you'd rather not be.

## Supported versions

Only the latest release gets fixes. Older 0.x versions don't.

## Known limits

Not bugs, but worth knowing; details in [PRIVACY.md](PRIVACY.md#honest-limits):

- `sabiauth/client.key` has no password: whoever copies it can join under that name until an admin runs `/sabiauth reset`.
- Offline-mode servers don't encrypt the game's traffic after the login.
