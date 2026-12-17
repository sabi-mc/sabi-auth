# CurseForge listing

The project's fields, the files to upload, then the description to paste (everything under "Description").
Create the project at authors.curseforge.com → Minecraft → Mods.

## Fields

| Field | Value |
|---|---|
| Name | Sabi Auth |
| Summary | Passwordless login for offline-mode servers: Ed25519 keys instead of passwords, new devices approved in Discord. |
| Main category | Server Utility |
| Other categories | Utility & QoL |
| License | Mozilla Public License 2.0 |
| Source | `https://github.com/sabi-mc/sabi-auth` |
| Issues | `https://github.com/sabi-mc/sabi-auth/issues` |
| Wiki | `https://github.com/sabi-mc/sabi-auth/blob/main/docs/SETUP.md` |
| Avatar | 400×400 PNG (CurseForge needs exactly that size; not WebP) |
| Description type | Markdown |

## Files

One file per jar, all with the same changelog (the GitHub release notes). Upload the jars themselves: CurseForge
doesn't allow links to downloads elsewhere.

| File | Display name | Loader | Game versions | Environment | Java | Relations |
|---|---|---|---|---|---|---|
| `sabi-auth-X+fabric.1.20.1.jar` | `Sabi Auth X (Fabric 1.20.1)` | Fabric | 1.20.1 | Client, Server | 17 | Fabric API: required |
| `sabi-auth-X+fabric.1.21.1.jar` | `Sabi Auth X (Fabric 1.21.1)` | Fabric | 1.21, 1.21.1 | Client, Server | 21 | Fabric API: required |
| `sabi-auth-X+fabric.1.21.11.jar` | `Sabi Auth X (Fabric 1.21.11)` | Fabric | 1.21.11 | Client, Server | 21 | Fabric API: required |
| `sabi-auth-X+fabric.26.2.jar` | `Sabi Auth X (Fabric 26.2)` | Fabric | 26.2 | Client, Server | 25 | Fabric API: required |
| `sabi-auth-X+neoforge.1.21.1.jar` | `Sabi Auth X (NeoForge 1.21.1)` | NeoForge | 1.21.1 | Client, Server | 21 | — |
| `sabi-auth-X+forge.1.20.1.jar` | `Sabi Auth X (Forge 1.20.1)` | Forge | 1.20.1 | Client, Server | 17 | — |

Release type: Release. Describe the mod as what it does (secures `online-mode=false` servers against name
theft); don't call those servers "cracked" or advertise the mod as a way to play without a licence.

---

## Description

**Passwordless login for offline-mode servers.** No `/register`, no `/login`, no passwords to leak.

In `online-mode=false` Minecraft doesn't encrypt traffic, so `/login <password>` crosses the network in plain text.
Sabi Auth uses keys instead, the same idea as SSH.

## How it works

- **Every join** is an **Ed25519** challenge-response. The server sends a random nonce and the client signs it with
  its private key. The private key never leaves the player's computer.
- **A new key** (first join, new PC, reinstalled game) isn't trusted automatically. The game opens Discord's
  **Authorize** page in the browser. One click, and the key is saved and the name is linked to that Discord account.
  Only members of *your* Discord server get in. A player who reinstalls the game later gets back in without a click.
- **Fallback:** an admin can let a waiting player in with `/sabiauth approve <player>`.
- **Without Discord** (`requireDiscord=false`): the first key that joins with a name is remembered (trust on first
  use); use the whitelist to decide who may claim a name.

## Protection

- Nobody can take someone else's name, and an old name can't be taken over without its old key.
- Joining with the name of someone who is online doesn't kick them.
- **Relay protection:** the signature covers the server address the player typed, so another server can't pass a
  player's login on to yours. The server learns its public address on the first join by itself.
- Operators' names can't be claimed through Discord: their first join needs an admin.
- A ban covers the key and the Discord account behind it, under any name.
- Once a week a join re-checks, without a click, that the player is still on your Discord server.
- Limits on logins waiting for confirmation, in total and per IP; known players never count.

## Setup

1. Install the mod on the **server and every client**. A client without it is told to install it.
2. Set `online-mode=false`.
3. For Discord: `/sabiauth config discordGuildId <your Discord server's ID>` and `/sabiauth config requireDiscord true`.
   That's all: the mod uses the shared "Sabi" Discord app with PKCE, with no client secret and no service of ours in
   between. Your server talks to Discord directly. You can also use your own app (`discordClientId`).
4. Language of what players see: `/sabiauth config language en` or `uk` (default `en`).

Step-by-step guide, every setting and what to do about each kick:
[SETUP.md](https://github.com/sabi-mc/sabi-auth/blob/main/docs/SETUP.md). No bot or panel needed, and it works on
rented hosts where only the game port is open.

## Commands (op level 3+, console, RCON)

| Command | What it does |
|---|---|
| `/sabiauth reset <player>` | forget the key (the player lost it) |
| `/sabiauth ban <player>` / `unban` | ban the key and the Discord account: kicks the player, and neither works under any name |
| `/sabiauth unlink <player>` | untie the name from Discord |
| `/sabiauth pending` | who is waiting, with codes |
| `/sabiauth approve <player>` / `deny` | let in / turn away a waiting player without Discord |
| `/sabiauth config [<setting> <value>]` | show or change settings, applied at once |

## Privacy

No telemetry, no servers of ours, no update checks. The mod never reads your Discord token, passwords or browser
files. The Discord permission is `guilds.members.read` for one server, and only your user ID is kept.
Everything the mod reads, writes and connects to is listed in
[PRIVACY.md](https://github.com/sabi-mc/sabi-auth/blob/main/PRIVACY.md).

Keep your `sabiauth/client.key` to yourself: whoever copies it can join under your name. Don't share your game
folder with it inside.

## Versions

Fabric 1.20.1 · 1.21.1 · 1.21.11 · 26.2 (Fabric Loader 0.18+ and Fabric API) · NeoForge 1.21.1 · Forge 1.20.1.
Pick the file whose name matches your loader and game version.

## License

Code: [MPL-2.0](https://github.com/sabi-mc/sabi-auth/blob/main/LICENSE). The "Sabi" name and icons aren't covered
by it: forks are welcome under a different name and icon.

Part of [Sabi](https://github.com/sabi-mc), a Minecraft server for friends and the mods around it.
