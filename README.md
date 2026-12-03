# SmartDNS Manager

DNS-менеджер с веб-панелью для **Keenetic и Netcraze с Entware** и **OpenWrt**. Можно настроить зашифрованный DNS для всей сети и выбрать отдельные серверы для нужных доменов.

[Скачать актуальную версию](https://github.com/shurshick/SmartDNS_Manager/releases/latest) · [Быстрый старт по DNS-AI](docs/AI_GROUPS_QUICKSTART.md) · [История изменений](CHANGELOG.md)

## Возможности

- **Зашифрованный DNS** по DoH3, DoH, DoQ и DoT через IPv4 и IPv6. Основные и резервные серверы, выбор по порядку или по задержке, кэш и профиль Cloudflare Gateway.
- **DNS для групп доменов.** Вручную задайте сервер или включите «Умный DNS-AI». Есть готовые группы для ChatGPT и Codex, Claude и Claude Code, Gemini и Antigravity. Менеджер проверяет сервер с роутера и при сбое ищет замену.
- **Локальные записи HOSTS.** Ручные записи, маски, исключения и подписки по ссылке или из файла. Есть импорт групп, обновление по расписанию и просмотр изменений перед применением.
- **Каталог Smart DNS.** Поиск серверов по протоколу, поставщику и результатам проверок. Можно добавить свои TXT- и JSON-подписки.
- **Диагностика и управление.** Проверка маршрута DNS-запроса, журнал в памяти, статистика и расход CPU/RAM. В панели доступны резервные копии, обновление с GitHub или из файла и полное удаление.

DNS-служба работает независимо от веб-панели. Менеджер управляет разрешением доменов, а доступность внешних Smart DNS-сервисов зависит от их операторов.

## Установка

| Платформа | Архитектуры |
|---|---|
| Keenetic / Netcraze с Entware | ARM64, MIPS LE, MIPS BE |
| OpenWrt с dnsmasq | ARM64, ARMv7, MIPS LE, MIPS BE, amd64 |

Для первой установки выполните команду **от root по SSH**. Оставьте текущий DNS включённым для скачивания пакета.

```sh
(f=$(mktemp) && curl -fLsS --connect-timeout 15 --max-time 120 "https://raw.githubusercontent.com/shurshick/SmartDNS_Manager/main/install.sh?t=$(date +%s)" -o "$f" && sh "$f"; r=$?; [ -z "${f:-}" ] || rm -f "$f"; exit "$r")
```

Откройте веб-панель по IP роутера на порту **8092**. Например, `http://192.168.1.1:8092/`. Панель рассчитана на доверенную локальную сеть.

- **Keenetic / Netcraze** получает запись `LAN-IP:5354` в системном профиле DNS. Штатные DoH/DoT могут иметь приоритет. [Инструкция для Keenetic / Netcraze](docs/INSTALL_KEENETIC.md)
- **OpenWrt** направляет запросы из dnsmasq в SmartDNS по `127.0.0.1#5354`. [Инструкция для OpenWrt](docs/INSTALL_OPENWRT.md)

Для обновления откройте **Настройки → Обновление менеджера**. [Автономная установка, обновление через SSH и удаление](docs/INSTALL.md)

## Документация

- [Включить готовые группы ChatGPT, Claude и Gemini](docs/AI_GROUPS_QUICKSTART.md)
- [Настроить DNS, HOSTS, группы правил и диагностику](docs/USAGE.md)
- [Транспорты, каталог и DNS-подписки](docs/SMART_DNS.md) · [Cloudflare Gateway](docs/GATEWAY.md) · [Источники HOSTS](docs/HOSTS_SOURCES.md)
- [Сборка и проверки](docs/ENGINEERING.md) · [Лицензия MIT](LICENSE) · [Сторонние компоненты](docs/THIRD_PARTY_LICENSES.md)

## Скриншоты

![Обзор SmartDNS Manager](screenshots/dashboard.png)

<details>
<summary>Группы правил, DNS-серверы и другие разделы</summary>

![Группы правил с Умным DNS-AI](screenshots/groups.png)

![DNS-серверы](screenshots/dns-servers.png)

![Источники](screenshots/sources.png)

![DNS-записи](screenshots/dns-records.png)

![Журнал DNS-запросов](screenshots/query-log.png)

![Диагностика и статистика](screenshots/diagnostics-statistics.png)

![Настройки](screenshots/settings.png)

[Каталог Smart DNS](screenshots/smartdns-catalog.png) · [Настройки DNS-AI на мобильном экране](screenshots/smartdns-ai-group.png)

</details>

## Развитие и поддержка

Проект предоставляется **«как есть», без технической поддержки со стороны автора**. Гарантий работоспособности на любой конфигурации, сроков исправления ошибок и выпуска обновлений нет.

SmartDNS Manager развивается собственными силами автора, в свободное время и за счёт личных средств. И время, и бюджет ограничены, поэтому развитие идёт по мере возможностей. Раздел Issues отключён.

[Обсуждения проекта на GitHub](https://github.com/shurshick/SmartDNS_Manager/discussions).
