# Modrinth: чернетка сторінки Sabi Auth (для 1.0.0)

Нижче є три частини: поля форми, сам опис (англійською, від «Опис» до кінця файлу) і що зробити перед публікацією.

## Поля

| Поле | Значення |
|---|---|
| Name | Sabi Auth |
| Slug | `sabi-auth` |
| Summary (≤ 256) | Passwordless login for offline-mode servers. Every join is an Ed25519 challenge-response; a new device is approved with one click in Discord. No passwords, no telemetry. |
| Categories | Management, Utility (+ Social, якщо дасть третю) |
| Environment | Client: required · Server: required |
| Loaders / versions | Fabric 1.20.1, 1.21.1, 1.21.11, 26.2 · NeoForge 1.21.1 · Forge 1.20.1 |
| Dependencies | Fabric API — required (лише у версій під Fabric) |
| License | MPL-2.0 |
| Links | Source: `https://github.com/sabi-mc/sabi-auth` · Issues: `…/issues` · Privacy: `…/blob/main/PRIVACY.md` |
| Icon | `common/src/main/resources/assets/sabiauth/icon.png` |
| Gallery | екран підключення з кодом; сторінка Discord «Authorize»; `/sabiauth config` у консолі |

## Перед публікацією

- **Зробити `sabi-mc/sabi-auth` публічним.** Зараз він приватний, тож посилання на код і на PRIVACY.md не відкриються. Крім того, MPL-2.0 вимагає дати код тим, хто отримує jar.
- **`/link` і Sabi Bot.** Бот живе в приватному репо `sabi-mc/sabi`, тож інші адміни його не мають. Вхід одним кліком працює без бота, а `/link` у них не буде, поки бот не стане публічним. Повідомлення «напиши боту Sabi» на чужих серверах можуть заплутати гравців.
- **Спільний Discord-застосунок «Sabi».** Його ID вшито в мод. Перевірити, чи Discord не обмежує кількість серверів, які ним користуються, і чи в профілі застосунку є посилання на Privacy Policy та Terms (Modrinth і Discord можуть спитати).
- Версії на Modrinth: по одній на кожен лоадер і версію гри (шість jar), номер версії той самий.

---

## Опис

# Sabi Auth

**Passwordless login for offline-mode (cracked) servers.** No `/register`, no `/login`, no passwords to leak.

In `online-mode=false` Minecraft does not encrypt traffic, so `/login <password>` crosses the network in plain text.
Sabi Auth uses keys instead, the same idea as SSH.

## How it works

- **Every join** is an **Ed25519** challenge-response. The server sends a random nonce and the client signs it with its
  private key. The private key never leaves the player's computer.
- **A new key** (first join, new PC, reinstalled game) is not trusted automatically. The game opens Discord's
  **Authorize** page in the browser. One click, and the key is saved and the nickname is linked to that Discord
  account. Only members of *your* Discord server get in. A player who reinstalls the game later gets back in
  without a click.
- **Fallback:** an admin can let a waiting player in with `/sabiauth approve <player>`.
- **Without Discord** (`requireDiscord=false`): the first key that joins with a nickname is remembered (trust on first use).

## Protection

- Nobody can take someone else's nickname, and an old nickname can't be taken over without its old key.
- Joining with the name of someone who is online does not kick them.
- **Relay protection:** the signature covers the server address the player typed, so another server can't forward
  a player's login to yours.
- Limits on pending logins, in total and per IP.

## Setup

1. Install the mod on the **server and every client**. A client without it is told to install it.
2. Set `online-mode=false`, and in `config/sabiauth/config.properties` set `requireDiscord=true`.
3. Give it your Discord server's ID: `/sabiauth config discordGuildId <ID>`. That is all: the mod uses the shared
   "Sabi" Discord app with PKCE, with no client secret and no service of ours in between. Your server talks to
   Discord directly. You can also use your own app: `discordClientId` plus the redirect `http://127.0.0.1:53134/sabiauth`.
4. Language of what players see: `/sabiauth config language en` or `uk` (default `en`).
5. Optional: `/sabiauth config serverAddresses play.example.com,203.0.113.7` (the addresses players type).

Step-by-step guide, every setting and what to do about common kicks: [SETUP.md](https://github.com/sabi-mc/sabi-auth/blob/main/docs/SETUP.md). No bot or panel needed.

## Commands (op level 3+, console, RCON)

| Command | What it does |
|---|---|
| `/sabiauth reset <player>` | forget the key (player lost it) |
| `/sabiauth ban <player>` / `unban` | ban the key: kicks the player, and the key won't work under any name |
| `/sabiauth unlink <player>` | unlink the nickname from Discord |
| `/sabiauth pending` | who is waiting, with codes |
| `/sabiauth approve <player>` / `deny` | let in / turn away a waiting player without Discord |
| `/sabiauth config [<key> <value>]` | show or change settings, applied instantly |

## Privacy

No telemetry, no servers of ours, no update checks. The mod never reads your Discord token, passwords or browser
files. The Discord permission is `guilds.members.read` for one server, and only your user ID is kept.
Everything the mod reads, writes and connects to is listed in
[PRIVACY.md](https://github.com/sabi-mc/sabi-auth/blob/main/PRIVACY.md).

## Versions

Fabric 1.20.1 · 1.21.1 · 1.21.11 · 26.2 (Fabric Loader 0.18+ and Fabric API) · NeoForge 1.21.1 · Forge 1.20.1.
Pick the file whose name matches your loader and game version.

## License

Code: [MPL-2.0](https://github.com/sabi-mc/sabi-auth/blob/main/LICENSE). The "Sabi" name and icons are not covered
by it: forks are welcome under a different name and icon.

Part of [Sabi](https://github.com/sabi-mc), a Minecraft server for friends and the mods around it.
