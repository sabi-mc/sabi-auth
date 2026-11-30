<p align="center">
  <img src="fabric/src/main/resources/assets/sabiauth/icon.png" alt="Sabi Auth" width="128">
</p>

<h1 align="center">Sabi Auth</h1>

<p align="center">
  Вхід без паролів для offline-серверів Minecraft.<br>
  Частина <a href="https://github.com/sabi-mc/sabi">Sabi</a> · Fabric 1.21.11
</p>

---

## Як це працює

- **Кожен вхід** — challenge-response на **Ed25519**: сервер дає випадковий nonce, клієнт підписує його своїм приватним ключем, сервер перевіряє підпис. Пароль не потрібен, перехоплювати нічого.
- **Новий ключ** (перший вхід, новий ПК) сервер не довіряє сам: гравець чекає на екрані підключення з кодом, вводить його в Discord (`/link КОД`, бот [Sabi](https://github.com/sabi-mc/sabi/tree/main/bot)), і лише тоді ключ записується, а нік прив'язується до цього Discord.
- **Захист:** чужий нік не займеш; старий нік без старого ключа не забереш; ніхто не викине гравця, зайшовши під його ніком; ліміти на запити, що чекають.
- Мод потрібен **і на сервері, і на клієнті** (один jar). Клієнт без мода не зайде.

## Встановлення

1. Fabric Loader для 1.21.11 + [Fabric API](https://modrinth.com/mod/fabric-api).
2. `sabi-auth-*.jar` з [Releases](https://github.com/sabi-mc/sabi-auth/releases) у `mods/` — на сервері й у кожного гравця.
3. На сервері: `online-mode=false`, а в `config/sabiauth/config.properties` — `requireDiscord=true` (за замовчуванням `false`: перший ключ ніка запам'ятовується сам).

## Команди (op рівня 3+, консоль, RCON)

| Команда | Що робить |
|---|---|
| `/sabiauth reset <нік>` | забути ключ (гравець загубив його) |
| `/sabiauth ban <нік>` / `unban` | бан ключа (кікає онлайн; ключ не пройде під жодним ніком) |
| `/sabiauth unlink <нік>` | відв'язати нік від Discord |
| `/sabiauth pending` | хто чекає з кодом: `Pending: нік=код;` |
| `/sabiauth approve <нік>` / `deny` | пустити / відхилити того, хто чекає, без Discord (якщо бот лежить) |
| `/sabiauth redeem <код> <discordId>` | для бота: підтвердити код |

## Збірка

JDK 21. `.\gradlew.bat build` → `fabric/build/libs/`. Dev: `.\gradlew.bat runServer`, `.\gradlew.bat runClient`.

```
common/   чиста Java без Minecraft: Ed25519, сховище ключів і прив'язок (SelfCheck — самоперевірка)
fabric/   шар під Fabric: етап конфігурації, екран очікування, команди, Mixin проти кіку дублем
```
