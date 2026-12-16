<p align="center">
  <img src="common/src/main/resources/assets/sabiauth/icon.png" alt="Sabi Auth" width="128">
</p>

<h1 align="center">Sabi Auth</h1>

<p align="center">
  Passwordless login for offline-mode Minecraft servers.<br>
  Part of <a href="https://github.com/sabi-mc">Sabi</a> · Fabric 1.20.1 · 1.21.1 · 1.21.11 · 26.2 · NeoForge 1.21.1 · Forge 1.20.1
</p>

<p align="center">
  <a href="https://github.com/sabi-mc/sabi-auth/actions/workflows/build.yml"><img src="https://github.com/sabi-mc/sabi-auth/actions/workflows/build.yml/badge.svg" alt="Build"></a>
  <a href="https://github.com/sabi-mc/sabi-auth/releases/latest"><img src="https://img.shields.io/github/v/release/sabi-mc/sabi-auth" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MPL--2.0-blue" alt="License: MPL-2.0"></a>
</p>

---

## How it works

- **Every join** is an **Ed25519** challenge-response: the server sends a random nonce, the client signs it with its
  private key, the server checks the signature. No password, nothing worth sniffing.
- **A new key** (first join, new PC) isn't trusted by itself: the game opens Discord's “Authorize” page in the
  browser, one click, and the key is saved and the name is linked to that Discord account. Someone who already
  authorized Sabi (reinstalled the game) gets in without a click. Only members of your Discord server get in.
- **Fallback:** an admin lets a waiting player in with `/sabiauth approve <name>`. With the optional Sabi bot
  (`discordBot=true`) the player can also send the code from the connect screen: `/link CODE`. Players from before
  Discord mode link their name in the browser once, on their next join.
- **Protection:** nobody takes someone else's name; an old name can't be taken without its old key; joining under the
  name of someone online doesn't kick them; a login can't be relayed from another server; limits on waiting logins.
- The mod is needed **on the server and on every client** (one jar for your loader). A client without it can't join.
- **Transparency:** no telemetry and no servers of ours; the Discord token is never read. Everything the mod reads,
  writes and connects to is in [PRIVACY.md](PRIVACY.md).

## Installing

Step-by-step guide for admins: **[docs/SETUP.md](docs/SETUP.md)** — basic mode in 2 minutes or login with Discord,
every command and setting, what to do about each kick. The mod works on its own: no bot or panel needed.

In short: the jar for your loader and version from [Releases](https://github.com/sabi-mc/sabi-auth/releases) into
`mods/` on the server and for every player; `online-mode=false`; for Discord, `/sabiauth config discordGuildId <ID>`
and `/sabiauth config requireDiscord true`.

## Commands (op level 3+, console, RCON)

| Command | What it does |
|---|---|
| `/sabiauth reset <name>` | forget the key (the player lost it) |
| `/sabiauth ban <name>` / `unban` | ban the key and the Discord account (kicks if online; the key can't join under any name, the Discord account can't confirm another name) |
| `/sabiauth unlink <name>` | untie the name from Discord |
| `/sabiauth pending` | who's waiting with a code: `Pending: name=code;` |
| `/sabiauth approve <name>` / `deny` | let in / turn away a waiting player without Discord |
| `/sabiauth redeem <code> <discordId>` | for the bot: confirm a code |
| `/sabiauth config [<setting> <value>]` | show or change settings, applied at once; every setting is in [SETUP.md](docs/SETUP.md#every-setting) |

## Building

NeoForge and Forge: JDK 21 (and JDK 17 for Forge); from the repo root `./gradlew build` → `neoforge/build/libs/`,
`forge/build/libs/`. `./gradlew check` also runs `SelfCheck`, the login scenarios without Minecraft.
Dev: `:neoforge:runServer`, `:neoforge:runClient`, `:forge:…`.

Fabric is a separate build in `fabric/` on [Stonecutter](https://stonecutter.kikugie.dev/): one source for every
version, differences in `//? if` comments. Gradle there runs on **JDK 25** (Loom for 26.x); Minecraft picks 17/21/25
by itself. `cd fabric; ./gradlew build` → `versions/<version>/build/libs/`. Dev: `:1.20.1:runServer`,
`:1.20.1:runClient`. The code in `src/` is in the state of the active version (1.21.11); to edit another, run
“Set active project to …”, and “Reset active project” before committing. Dev servers share one port: run one at a time.

```
common/    plain Java, no Minecraft: Ed25519, key store, all login logic (AuthServer), Discord OAuth2 + PKCE; SelfCheck
fabric/    Fabric 1.20.1–26.2 (Stonecutter): ConfigPhase — configuration stage (1.20.5+), LoginPhase — login stage (1.20.1),
           commands, mixin against duplicate-login kicks
neoforge/  NeoForge 1.21.1 (same protocol as Fabric 1.20.5+)
forge/     Forge 1.20.1: no configuration stage, so the login is checked at the login stage (PlayerNegotiationEvent)
mc-common/ /sabiauth commands shared by NeoForge and Forge
```

## License

Code: [Mozilla Public License 2.0](LICENSE). Use it, change it, put it in your projects and modpacks; if you
distribute a changed version, the changed files of this code stay open under MPL-2.0.

The “Sabi” name and icons (logos) are **not** covered by that license: they're for the Sabi project only. Forks are
welcome, under a different name and with different icons, so nobody mistakes them for the original.
