# Setting up Sabi Auth on your server

Sabi Auth lets players on an offline-mode (`online-mode=false`) server log in **without passwords**: every
player's game has its own key, and nobody can join under someone else's name.

The mod works on its own. You don't need a bot, a web panel, a database or any service of ours, and it runs on
any host, including rented ones where only the game port is open.

There are two ways to set it up:

| | **A. Basic** | **B. With Discord** |
|---|---|---|
| Who may play | anyone you let in (use the whitelist) | members of your Discord server |
| A player's first join | the first key for a name is remembered | one click in the browser (“Authorize”) |
| New PC / reinstalled game | you reset their key with a command | one click again, or none at all |
| Setup time | 2 minutes | 5 minutes |

Start with A. You can switch to B at any time.

---

## Before you start

- A Minecraft server with one of these loaders:
  - **Fabric** (Loader 0.18 or newer, plus [Fabric API](https://modrinth.com/mod/fabric-api)) on 1.20.1, 1.21.1, 1.21.11 or 26.2;
  - **NeoForge** on 1.21.1;
  - **Forge** on 1.20.1.
- Operator rights on the server (op level 3 or higher) or access to its console.

## A. Basic setup

1. **Download the right file.** Get the jar that matches your loader and Minecraft version from
   [Releases](https://github.com/sabi-mc/sabi-auth/releases). For example, `sabi-auth-1.0.0+fabric.1.21.11.jar` is
   for Fabric on 1.21.11.
2. **Put it on the server.** Copy the jar into the server's `mods/` folder.
3. **Give it to every player.** Each player puts **the same jar** into their own `mods/` folder. The mod is needed on
   both sides: a game without it can't join.
4. **Turn off Mojang checks.** In `server.properties`, set `online-mode=false`.
5. **Turn on the whitelist.** Run `whitelist on`, then `whitelist add <name>` for every player. In basic mode,
   whoever joins with a name first owns it, so the whitelist decides who may claim a name.
6. **Pick the players' language.** Kick messages and the connect screen are in English by default. For Ukrainian,
   run `/sabiauth config language uk`.
7. **Start the server.** On first start the mod creates `config/sabiauth/config.properties`. Every setting there
   can also be changed with `/sabiauth config …`, which takes effect at once without a restart.

That's it. Each player's game creates a key (`<game folder>/sabiauth/client.key`) on first launch. When they first
join, the server remembers that key for their name. From then on, only that key can join as that name.

**When a player moves to a new PC or reinstalls the game,** their key is gone and the server kicks them with
“This name is registered with another key”. Run `/sabiauth reset <name>` and they can join again. If they can copy
their old `sabiauth/client.key` file to the new game folder instead, nothing needs resetting.

**Tell players to keep that file to themselves.** Whoever has a copy of `sabiauth/client.key` can join under that
name, so a game folder or modpack shared with friends must not include the `sabiauth/` folder. If a key may have
leaked, `/sabiauth reset <name>` makes it useless.

## B. With Discord

In this mode your Discord server is the list of who may play. A player with a key the server hasn't seen before
confirms it with Discord in their browser.

1. **Do the basic setup** (steps 1–4 and 6 above). You don't need the whitelist in this mode, since Discord
   membership does that job, but you may keep it.
2. **Copy your Discord server's ID.** In Discord, right-click your server's icon and choose **Copy Server ID**. If
   that item is missing, turn on **User Settings → Advanced → Developer Mode** and try again.
3. **Give the ID to the mod.**
   ```
   /sabiauth config discordGuildId <ID>
   ```
4. **Turn Discord mode on.**
   ```
   /sabiauth config requireDiscord true
   ```
5. **Tell the mod your server's address.** Use the address players type in the game, without the port. Separate
   several addresses with commas.
   ```
   /sabiauth config serverAddresses play.example.com,203.0.113.7
   ```
   Every login is signed for the address the player typed, so another server can't pass your players' logins on to
   yours. If you skip this step, the first public address a player joins through is saved here by itself (LAN,
   localhost and Tailscale addresses aren't). Players who use another address are then told which one to use; add
   theirs with this command. `/sabiauth config` lists the addresses players used lately as `seenAddresses`.
6. **Check it.** Run `/sabiauth config`. It should show `requireDiscord=true`, your `discordGuildId` and
   `oneClick=on`.

The server needs outbound HTTPS to `discord.com`, which every host has. Nothing has to be opened inbound.

### What a new player sees

1. They join. The connect screen says “Confirm the login in your browser (Discord)” and their browser opens a
   Discord page.
2. They click **Authorize**. This lets the mod check one thing: that they are a member of your Discord server.
3. A few seconds later the game joins by itself. Their name is now tied to their Discord account.

If they reinstall the game or move to a new PC, the same happens again, usually without even a click. You don't
have to do anything.

**If someone isn't on your Discord server,** they're kicked with “You're not on our Discord server”. Invite them,
and they can join.

**Every 7 days** (`discordRecheckDays`) a join checks again that the player is still on your Discord server: the
browser opens and closes by itself, no click. Someone you removed from Discord is kicked at that point. To shut
someone out at once, use `/sabiauth ban <name>`.

**Operators' names** (in `ops.json`) that aren't tied to Discord yet can't be claimed through Discord: otherwise
anyone on your Discord server could join first under an op's name and get op rights. Such a join waits for you to
run `/sabiauth approve <name>`; after that the player links Discord on their next join.

**If the browser didn't open or Discord is down,** the player waits on the connect screen for up to 5 minutes. Run
`/sabiauth pending` to see who's waiting, then `/sabiauth approve <name>` to let them in or `/sabiauth deny <name>`
to turn them away.

### Players who joined before you turned Discord on

Their names have keys, but those names aren't tied to Discord yet. On their next join the browser opens Discord's
page once, like for a new player, and the name gets linked. Until then a name is protected only by its key: if one
of them moves to a new PC first, they're kicked with “This name already has a key but isn't linked to Discord yet”.
They can join once from the old game to link, or you run `/sabiauth reset <name>` and their next join goes through
Discord.

Players with a Sabi Auth older than 0.9 just join and stay unlinked until they update.

---

## Every command

All commands need op level 3 or higher. They also work from the server console and RCON.

| Command | What it does |
|---|---|
| `/sabiauth config` | Shows the current settings. |
| `/sabiauth config <setting> <value>` | Changes a setting and applies it at once. `default` puts back the default value. |
| `/sabiauth reset <name>` | Forgets a player's key (new PC, lost key). Their next join registers a new key. |
| `/sabiauth ban <name>` | Bans the player's key and their Discord account. Kicks them if they're online; the key can't join under any name, and the Discord account can't confirm another name. |
| `/sabiauth unban <name>` | Lifts both bans. |
| `/sabiauth unlink <name>` | Unties a name from its Discord account. |
| `/sabiauth pending` | Lists players waiting for Discord confirmation. |
| `/sabiauth approve <name>` | Lets a waiting player in without Discord. |
| `/sabiauth deny <name>` | Turns a waiting player away. |

## Every setting

They live in `config/sabiauth/config.properties`. Change them with `/sabiauth config` rather than by editing the
file, so they apply without a restart.

| Setting | Default | What it does |
|---|---|---|
| `language` | `en` | Language players see: `en` or `uk`. |
| `requireDiscord` | `false` | `true` makes a new key go through Discord (setup B). |
| `discordGuildId` | empty | Your Discord server's ID. Its members may play. |
| `serverAddresses` | empty | Addresses players connect with, comma-separated. While empty, the first public address a player joins through is saved here. |
| `discordClientId` | empty | Leave empty to use the shared “Sabi” Discord app. See below. |
| `discordRedirect` | empty | Only with your own Discord app. See below. |
| `discordRecheckDays` | `7` | With Discord mode: every this many days a player's join checks in the browser (no click) that they're still on your Discord server. Someone you removed from Discord can't join after that. `0` turns it off. |
| `maxWaiting` | `20` | How many new keys may wait for Discord or an admin at once (at most 2 from one IP). Players whose key the server knows never count, so a flood of fake joins can't lock them out. Raise it if a crowd joins for the first time. |
| `discordBot` | `false` | `true` only if the Sabi Discord bot runs for your server: players are then also told to send its `/link` a code. |

### Your own Discord app (optional)

By default the browser page says “Sabi wants to access your account”. To show your own name and depend on nothing of
ours:

1. In the [Discord Developer Portal](https://discord.com/developers/applications), click **New Application**.
2. Open **OAuth2**, add the redirect `http://127.0.0.1:53134/sabiauth` and save.
3. Copy the **Client ID** and run `/sabiauth config discordClientId <Client ID>`.

You don't need a client secret or a bot for this.

## When something goes wrong

| A player sees | What to do |
|---|---|
| “This server needs the Sabi Auth mod, version 0.5 or newer” | They don't have the mod, or have an old one. Give them the current jar. |
| “This name is registered with another key” | New PC or reinstalled game in basic mode: `/sabiauth reset <name>`. |
| “This name already has a key but isn't linked to Discord yet” | See [Players who joined before you turned Discord on](#players-who-joined-before-you-turned-discord-on). |
| “You're not on our Discord server” | Invite them to your Discord server. |
| “This name is linked to another Discord account” | Someone else owns the name. If it's a mistake: `/sabiauth unlink <name>`. |
| “You're banned on this server” | You banned their key or their Discord account: `/sabiauth unban <name>`. |
| “This name is a server operator's” | An op's first join: `/sabiauth approve <name>` if it's really them. |
| “This login was signed for …, not for this server” | They joined through an address you didn't list. Add it to `serverAddresses`. |
| “Too many logins are waiting for confirmation” | Many new players (or someone flooding the server) are waiting at once. They can try again in a few minutes, or raise `maxWaiting`. |
| “Time's up (5 min)” | They didn't confirm in Discord. Ask them to join again, or use `approve` while they wait. |
| “This name is already in the game” | The game probably crashed a moment ago. Wait 30 seconds and join again. |

The server log has a line for every login (`Sabi Auth: <name> -> …`), which usually shows why a join failed.

## What the mod reads, writes and connects to

All of it is listed in [PRIVACY.md](../PRIVACY.md).

## Optional extras

Sabi Auth is part of [Sabi](https://github.com/sabi-mc), a set of mods and tools for running a Minecraft server. A
Discord bot (players type `/link <code>` in Discord instead of waiting for you to approve; turn on `discordBot` for
it) and a web admin panel are being built there. The mod doesn't need either of them.
