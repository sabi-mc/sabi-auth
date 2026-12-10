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
- **Запасний шлях:** на екрані підключення є код, його можна ввести боту ([Sabi](https://github.com/sabi-mc/sabi/tree/main/bot)): `/link КОД`.
- **Захист:** чужий нік не займеш; старий нік без старого ключа не забереш; ніхто не викине гравця, зайшовши під його ніком; ліміти на запити, що чекають.
- Мод потрібен **і на сервері, і на клієнті** (один jar під свій лоадер). Клієнт без мода не зайде.
- **Прозорість:** без телеметрії й без наших серверів, токен Discord не читається. Що саме мод читає, пише й куди підключається — у [PRIVACY.md](PRIVACY.md).

## Встановлення

1. Fabric Loader 0.18+ і [Fabric API](https://modrinth.com/mod/fabric-api) (Minecraft 1.20.1, 1.21.1, 1.21.11 або 26.2) **або** NeoForge для 1.21.1, **або** Forge для 1.20.1.
2. jar під свій лоадер і версію (`+fabric.1.21.11`, `+neoforge.1.21.1`, `+forge.1.20.1`…) з [Releases](https://github.com/sabi-mc/sabi-auth/releases) у `mods/` — на сервері й у кожного гравця.
3. На сервері: `online-mode=false`, а в `config/sabiauth/config.properties` — `requireDiscord=true` (за замовчуванням `false`: перший ключ ніка запам'ятовується сам). Мова того, що бачать гравці: `language=uk` або `en` (за замовчуванням `en`).
4. Вхід одним кліком через Discord: вписати ID свого Discord-сервера (правий клік по серверу → «Копіювати ID сервера») — `/sabiauth config discordGuildId <ID>` або вкладка «Налаштування» [Sabi Panel](https://github.com/sabi-mc/sabi/tree/main/panel). Більше нічого: мод користується спільним застосунком «Sabi» через PKCE, без секретів і без жодного нашого сервісу — сервер говорить із Discord напряму. Хочеш, щоб гравці бачили назву твого застосунку: створи свій у [Developer Portal](https://discord.com/developers/applications), додай Redirect `http://127.0.0.1:53134/sabiauth` і впиши `discordClientId`.
5. Адреси сервера: `/sabiauth config serverAddresses play.example.com,203.0.113.7` (як їх вводять гравці, порт не потрібен). Вхід підписується разом з адресою, яку ввів гравець, тож чужий сервер не зможе переслати вхід гравця на ваш. Через які адреси реально заходили, показує `/sabiauth config` (`seenAddresses`).

## Команди (op рівня 3+, консоль, RCON)

| Команда | Що робить |
|---|---|
| `/sabiauth reset <нік>` | забути ключ (гравець загубив його) |
| `/sabiauth ban <нік>` / `unban` | бан ключа (кікає онлайн; ключ не пройде під жодним ніком) |
| `/sabiauth unlink <нік>` | відв'язати нік від Discord |
| `/sabiauth pending` | хто чекає з кодом: `Pending: нік=код;` |
| `/sabiauth approve <нік>` / `deny` | пустити / відхилити того, хто чекає, без Discord (якщо бот лежить) |
| `/sabiauth redeem <код> <discordId>` | для бота: підтвердити код |
| `/sabiauth config` | поточні налаштування одним рядком |
| `/sabiauth config <ключ> <значення>` | змінити й застосувати одразу: `requireDiscord`, `language` (`en`/`uk`), `discordGuildId`, `discordClientId`, `discordRedirect`, `serverAddresses` (`default` — значення за замовчуванням) |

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
