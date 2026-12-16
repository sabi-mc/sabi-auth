<p align="center">
  <img src="common/src/main/resources/assets/sabiauth/icon.png" alt="Sabi Auth" width="128">
</p>

<h1 align="center">Sabi Auth</h1>

<p align="center">
  Вхід без паролів для offline-серверів Minecraft.<br>
  Частина <a href="https://github.com/sabi-mc/sabi">Sabi</a> · Fabric 1.20.1 · 1.21.1 · 1.21.11 · 26.2 · NeoForge 1.21.1 · Forge 1.20.1
</p>

---

## Як це працює

- **Кожен вхід** — challenge-response на **Ed25519**: сервер дає випадковий nonce, клієнт підписує його своїм приватним ключем, сервер перевіряє підпис. Пароль не потрібен, перехоплювати нічого.
- **Новий ключ** (перший вхід, новий ПК) сервер не довіряє сам: гра відкриває в браузері сторінку Discord «Authorize», один клік — і ключ записується, а нік прив'язується до цього Discord. Хто вже авторизував Sabi (перевстановив гру), заходить узагалі без кліку. Пускає лише учасників вашого Discord-сервера.
- **Запасний шлях:** адмін пускає гравця, що чекає, командою `/sabiauth approve <нік>`. З ботом Sabi (необов'язковий, `discordBot=true`) гравець сам вводить код з екрана: `/link КОД`. Старі гравці (зайшли ще до Discord-режиму) при наступному вході один раз прив'язують нік у браузері.
- **Захист:** чужий нік не займеш; старий нік без старого ключа не забереш; ніхто не викине гравця, зайшовши під його ніком; ліміти на запити, що чекають.
- Мод потрібен **і на сервері, і на клієнті** (один jar під свій лоадер). Клієнт без мода не зайде.
- **Прозорість:** без телеметрії й без наших серверів, токен Discord не читається. Що саме мод читає, пише й куди підключається — у [PRIVACY.md](PRIVACY.md).

## Встановлення

Покрокова інструкція для адміна (англійською): **[docs/SETUP.md](docs/SETUP.md)** — базовий режим за 2 хвилини або
вхід через Discord, усі команди й налаштування, що робити з типовими кіками. Мод самодостатній: бот і панель не потрібні.

Коротко: jar під свій лоадер і версію з [Releases](https://github.com/sabi-mc/sabi-auth/releases) у `mods/` — на
сервері й у кожного гравця; `online-mode=false`; для Discord — `/sabiauth config discordGuildId <ID>` і
`/sabiauth config requireDiscord true`.

## Команди (op рівня 3+, консоль, RCON)

| Команда | Що робить |
|---|---|
| `/sabiauth reset <нік>` | забути ключ (гравець загубив його) |
| `/sabiauth ban <нік>` / `unban` | бан ключа й Discord-акаунта (кікає онлайн; ключ не пройде під жодним ніком, а Discord не підтвердить інший нік) |
| `/sabiauth unlink <нік>` | відв'язати нік від Discord |
| `/sabiauth pending` | хто чекає з кодом: `Pending: нік=код;` |
| `/sabiauth approve <нік>` / `deny` | пустити / відхилити того, хто чекає, без Discord |
| `/sabiauth redeem <код> <discordId>` | для бота: підтвердити код |
| `/sabiauth config` | поточні налаштування одним рядком |
| `/sabiauth config <ключ> <значення>` | змінити й застосувати одразу: `requireDiscord`, `language` (`en`/`uk`), `discordGuildId`, `discordClientId`, `discordRedirect`, `serverAddresses` (порожньо: перша публічна адреса, через яку зайшли, запишеться сама), `discordRecheckDays` (раз на скільки днів перевіряти, що гравець ще на Discord-сервері; `0` — ніколи), `discordBot` (`true` — є бот Sabi, гравцям показується його `/link`) (`default` — значення за замовчуванням) |

## Збірка

NeoForge і Forge: JDK 21 (і JDK 17 для Forge), з кореня `.\gradlew.bat build` → `neoforge/build/libs/`, `forge/build/libs/`.
Dev: `:neoforge:runServer`, `:neoforge:runClient`, `:forge:…`.

Fabric — окрема збірка в `fabric/` на [Stonecutter](https://stonecutter.kikugie.dev/): один код на всі версії, відмінності —
коментарями `//? if`. Gradle там іде на **JDK 25** (Loom для 26.x), Minecraft — на 17/21/25 сам.
`cd fabric; .\gradlew.bat build` → `versions/<версія>/build/libs/`. Dev: `:1.20.1:runServer`, `:1.20.1:runClient`.
Код у `src/` — у стані активної версії (1.21.11); щоб редагувати іншу, задача «Set active project to …», перед комітом — «Reset active project».
Сервери слухають один порт: запускай по одному.

```
common/    чиста Java без Minecraft: Ed25519, сховище ключів, уся логіка входу (AuthServer), Discord OAuth2 + PKCE; SelfCheck у `gradlew check`
fabric/    Fabric 1.20.1–26.2 (Stonecutter): ConfigPhase — етап конфігурації (1.20.5+), LoginPhase — етап логіна (1.20.1),
           команди, Mixin проти кіку дублем
neoforge/  NeoForge 1.21.1 (протокол той самий, що у Fabric 1.20.5+)
forge/     Forge 1.20.1: етапу конфігурації нема, тож вхід перевіряється на етапі логіна (PlayerNegotiationEvent)
mc-common/ команди /sabiauth, спільні для NeoForge і Forge
```

## Ліцензія

Код — [Mozilla Public License 2.0](LICENSE): користуйся, змінюй, вбудовуй у свої проєкти й модпаки; якщо
роздаєш змінену версію, змінені файли цього коду мають лишатися відкритими під MPL-2.0.

Назва «Sabi» та іконки (логотипи) під цю ліцензію **не** підпадають: вони лише для проєкту Sabi.
Форк можна робити, але під іншою назвою та з іншими іконками, щоб ніхто не плутав його з оригіналом.
