# Transparency: what Sabi Auth does and doesn't do

Sabi Auth is a login mod. Below is **everything** it reads, writes and connects to. If anything here doesn't match
the code, that's a bug: please open an issue.

## What the mod doesn't do

- **Doesn't read** your Discord token, passwords, cookies, browser files, other mods or any files outside its own folder.
- **Doesn't send** anything to us: Sabi has no server of its own, no telemetry, no analytics, no update checks.
- **Doesn't ask** for a password, neither the game's nor Discord's. Logging in to Discord happens on `discord.com` in
  your own browser.
- **Doesn't read** your messages, friends or the list of your Discord servers, and doesn't post anything as you.
- **Doesn't start** any programs. The only thing it opens is a `discord.com` page in your browser when it asks you to
  confirm a login.

## On the player's computer (client)

**Files.** One file: `<game folder>/sabiauth/client.key`, your Ed25519 key, created on first launch. The private
part **never leaves your computer**: the server only gets the public key and a signature.

**Network.**
1. The game's usual connection to the server you join. Through it the mod sends only: the public key, a signature,
   the server address you typed (so another server can't relay your login), and during a Discord login a one-time
   code from Discord and a one-time PKCE key.
2. Only when the server asks to confirm a new key through Discord:
   - the mod opens `https://discord.com/oauth2/authorize?...` in your browser. The mod builds that address itself and
     the host is always `discord.com` (the server only sends an app ID, so it can't slip in another site);
   - for up to 6 minutes it listens on `127.0.0.1:53134`. Only **your own computer** can reach it; it takes one
     redirect from Discord with the matching “state” and closes at once.

**What the Discord permission shows.** Discord's page asks for `guilds.members.read`. It lets the mod read **your
membership in one Discord server**: the one the game's admin set. Discord's answer holds your profile on that server
(ID, name, nickname, roles, join date). The mod takes **only the ID** and drops the rest. This permission doesn't give
the list of your servers (`guilds`), your email, messages or friends.

To revoke it: Discord → Settings → **Authorized Apps** → Sabi → Deauthorize. Your next join with a new key then
asks for one click again.

## On the game server

**Network.** Only `discord.com`, only during a Discord login, two requests:
1. `POST https://discord.com/api/v10/oauth2/token` — swap the code for a token (PKCE, **no secret at all**);
2. `GET https://discord.com/api/v10/users/@me/guilds/<server ID>/member` — learn your ID and whether you're a member.

The token is used once, **not stored and not logged**. The server never asks Discord for your token later. Every
`discordRecheckDays` days (7 by default) a join goes through this exchange again by itself, to check you're still on
the Discord server.

**Files** (folder `config/sabiauth/`):

| File | What's in it |
|---|---|
| `config.properties` | the admin's settings |
| `keys.properties` | name → public key; name → Discord ID and the day of the last Discord check; banned keys and Discord IDs |

The mod also **reads** the server's `ops.json` (operators' names only), so their names can't be claimed through Discord.

One-time codes for `/link` live in memory only and are gone in 5–10 minutes.

**The server log** has: the name, the login result, the address the player joined through, and the Discord ID on a
Discord login. The server's admin sees this (as they see your IP address: Minecraft itself does that).

## Who sees what

| Who | What they see |
|---|---|
| **Us (Sabi's authors)** | Through the mod, none of the above (the Sabi bot only works on our own Discord servers; see below). No tokens, IDs or names: the exchange goes straight between the game server and Discord, with no service of ours in between. The “Sabi” Discord app is only an ID through which Discord shows its permission page. |
| **The game server's admin** | Your name, public key, Discord ID, IP and the address you joined through. |
| **Discord** | That you allowed the Sabi app to read your membership (like any “Log in with Discord”). |
| **Other players** | Nothing new. |

To depend not even on our app's ID, an admin sets their own (`discordClientId`): see [SETUP.md](docs/SETUP.md#your-own-discord-app-optional).

## The Sabi Discord bot

The Sabi bot is a separate program: the mod doesn't need it, and the bot doesn't need the mod. Anyone running
their own copy gives it their own Discord app's token (in `bot.properties`), so that copy is theirs, not ours. Our own copy
runs as the “Sabi” Discord app, the same app the mod's browser login uses, and only on the Sabi project's Discord
servers (it isn't public and leaves any other server). This section is about what the bot does wherever it runs:

- **It reads no messages.** It connects to Discord with no privileged intents, so it sees only the slash commands
  sent to it (`/link`, `/status`, the admin commands) and who sent them.
- On a game server with Sabi Auth, `/link CODE` passes the code and your Discord ID to it, which links your name as with a browser login.
- For the game server's admin panel it fetches, for each linked player, their Discord display name, username and role
  IDs on that Discord server, and writes them with the server's role names into `config/sabiauth/discord.json` in the
  game server's folder. Roles the admin chooses become name badges in the game.
- Its log has the commands it ran and the Discord username that sent each one.
- It stores nothing else and sends nothing anywhere but to Discord and the game server it belongs to.

The bot's code is part of the Sabi project and isn't published yet.

## Check it yourself

- All network code is in two files shared by every loader:
  [`DiscordLoopback.java`](common/src/main/java/dev/sabi/auth/DiscordLoopback.java) (client) and
  [`DiscordOAuth.java`](common/src/main/java/dev/sabi/auth/DiscordOAuth.java) (server).
  Searching the repo for `URI.create`, `openConnection`, `ServerSocket` finds only them.
- File access: `SabiAuth.loadOrCreateKey` / `writeAtomically`, `KeyStore` and the config in `AuthServer.java`, all in
  `common/`. The Fabric, NeoForge and Forge layers only pass packets and commands.
- Cryptography is only what Java has built in (Ed25519, SHA-256); there's none of our own.
- You can build the jar yourself: `./gradlew build`. Every release lists the SHA-256 of each jar.

## Honest limits

- `client.key` sits on disk without a password, like a browser cookie: anyone with access to your computer or a copy
  of your game folder can copy it. **Don't share your game folder or this file** (send modpacks without the
  `sabiauth/` folder). If you lose it or suspect it was copied, ask the admin for `/sabiauth reset <name>`: the copied
  key stops working, and in Discord mode your next join links a new key to your Discord again.
- An `online-mode=false` server doesn't encrypt the game's traffic (that's Minecraft, not the mod). The login itself
  doesn't suffer: the signature is one-time and tied to the server, so it can't be reused. Chat and gameplay after
  the login are still unencrypted, as on any offline-mode server.
- Relay protection checks the address the player typed against `serverAddresses`. While that's empty, the server
  saves the first public address someone joins through; until that first join, any address is accepted.
