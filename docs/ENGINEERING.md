# Разработка SmartDNS Manager

Базовая версия для сравнения — опубликованный предварительный выпуск 0.6.9. Отчёт охватывает локальное дерево исходников, сборку, тесты, упаковку, публичный checkout и доступные инструменты. Команды ниже выполняются из `SmartDNS_Manager`, если явно не указан другой каталог.

## Карта проекта и результаты аудита

| Область | Исходники и проверяемые границы |
|---|---|
| DNS | `core/src/main.c` владеет сокетами, потоками, загрузкой HOSTS и диспетчеризацией ролей. `wire.c`, `hosts.c`, `cache.c` отвечают за пакеты, правила и TTL. `transport.c`, `quic.c` и `http3.c` ведут DoH, DoH3, DoT, DoQ, bootstrap и TLS. `telemetry.c` ведёт журнал и агрегаты. |
| Менеджер | `server.c`, `routes.c`, `api.c` реализуют HTTP и IPC. `rules.c` и `operations.c` собирают, применяют и восстанавливают снимки. `net.c` и `util.c` обслуживают сетевые операции и хранение. `tasks.c` запускает ограниченные временные задачи. |
| Панель | HTML, JS и CSS в `manager/web/` встраиваются через `scripts/embed-assets.py`. Проверки должны поднимать собранный бинарник, чтобы увидеть фактически встроенные ресурсы. Playwright дополняет проверку API для адаптивной вёрстки и взаимодействий. |
| Роутеры | `manager/src/install.c`, `dns_restore.c` и `packaging/` обслуживают выбор платформы, установку, обновление, откат, удаление и восстановление DNS. Проверять штатный DNS на 53 отдельно от прямого порта SmartDNS. |
| Сборка | CMake включает C11 и `-Wall -Wextra -Wpedantic -Werror`. Скрипты собирают статический ELF через Zig/musl с закреплёнными OpenSSL, ngtcp2, nghttp3 и json-c. Go входит только в локальные сетевые фикстуры. |
| Поставка | Три пакета Keenetic/Netcraze с Entware для ARM64 и MIPS LE/BE. Пять пакетов OpenWrt для amd64, ARM64, ARMv7 и MIPS LE/BE. Две службы запускают один и тот же ELF. |

Репозиторий содержит исходники C11, панель, тесты и файлы сборки. Артефакты и логи создаются в `work/` и `dist-v*/`. Настройки реальных роутеров и архивы предыдущих версий в Git не входят.

## Команды

Нужен Linux x86_64 или WSL Ubuntu 24.04, Python 3.12+, CMake, Ninja, GNU Make, Perl, patch, pkg-config, компилятор C, binutils и Node.js. Для полного профиля дополнительно нужны Clang, ShellCheck, QEMU user mode и Go 1.26. На Ubuntu 24.04 можно установить системные инструменты так:

```sh
sudo apt install build-essential cmake ninja-build perl patch pkg-config python3 nodejs clang shellcheck qemu-user
```

Go нужен только для сетевых тестов. При первой сборке скрипт скачивает закреплённые версии Zig и библиотек, сверяет SHA-256 и сохраняет их в `~/smartdns-c11-build`. Сборка приложения и CMake-кэш находятся в `work/build/<arch>/cmake` каждого checkout.

Быстрый профиль под Linux:

```sh
python3 scripts/engineering.py fast
```

Он проверяет синтаксис JavaScript и семи shell-скриптов поставки, пересобирает amd64, запускает CTest и сценарии панели/API. На Windows его можно запустить командой `wsl -d Ubuntu-24.04 --exec python3 scripts/engineering.py fast`.

Полный профиль из свежего клона с Go из `PATH`:

```sh
python3 scripts/build-core-deps.py --arch native
python3 scripts/engineering.py full --without-baseline
```

Если доступны восемь архивов исторической 0.6.9, передайте их каталог через `--baseline-dir /path/to/dist-v0.6.9` вместо `--without-baseline`. Без флага полный профиль ожидает их в `dist-v0.6.9/`. Вариант без исторических архивов выполняет сборку, функциональные проверки, санитайзеры и верификацию пакетов.

Под Windows Go 1.26 доступен на хосте, поэтому Go-фикстура собирается под Linux перед запуском WSL. Команды PowerShell отдельным процессом:

```powershell
New-Item -ItemType Directory -Force work/engineering | Out-Null
$env:GOOS = 'linux'
$env:GOARCH = 'amd64'
$env:CGO_ENABLED = '0'
Push-Location core/integration
try {
    go test -c -o ../../work/engineering/protocol.test
    if ($LASTEXITCODE) { throw 'Сборка Go-фикстуры завершилась ошибкой' }
} finally { Pop-Location }
wsl -d Ubuntu-24.04 --exec python3 scripts/build-core-deps.py --arch native
wsl -d Ubuntu-24.04 --exec python3 scripts/engineering.py full --without-baseline --protocol-harness work/engineering/protocol.test
```

Полный профиль собирает пять архитектур и проверяет ELF через readelf. Затем выполняет CTest, нативные ASan/UBSan-тесты, `clang --analyze` на рукописных C-файлах, ShellCheck, QEMU smoke, протокольные и установочные фикстуры на пяти архитектурах, сравнение производительности и подготовку пакетов. Нативной сборке с санитайзерами нужен установленный хостовый префикс OpenSSL ≥3.5, ngtcp2, nghttp3 ≥1.19 и json-c ≥0.19 с исправлением f291fa8. Скрипт использует `~/smartdns-c11-build/native/prefix` в текущей среде. Задайте `--native-prefix` и `--dependency-root`, если каталоги отличаются. Санитайзеры собирают код приложения из исходников, а зависимости берутся из проверенного префикса.

Каждый запуск пишет `report.json` и отдельные журналы в `work/engineering/<run>/`. Диагностика Clang и ShellCheck отмечена как рекомендательная, её нужно прочитать даже при коде выхода 0. Ошибки сборки анализатора, санитайзеров, тестов и обязательных проверок приводят к ненулевому коду выхода. Матрица протоколов запускает по две архитектуры параллельно, пишет отдельные журналы в `<run>/protocol/` и завершается до бенчмарка. Для слабой машины используйте `--matrix-jobs 1`. Перед выводом о поддержке IPv6 проверьте строки `SKIP`. Для теста RSS под Clang ASan применяется тот же допуск 4 МиБ, что и под GCC ASan. В выпускной сборке остаётся 1 МиБ.

Точечные команды для повторной проверки:

```sh
python3 scripts/build-core.py --arch arm64
ctest --test-dir work/build/amd64/cmake --output-on-failure
python3 scripts/test-native-manager.py --binary work/build/amd64/smartdns-core
python3 scripts/test-qemu.py
python3 scripts/test-core-architectures.py --harness work/engineering/protocol.test
python3 scripts/bench-regression.py --enforce
```

Для архива и автономного комплекта из существующих сборок:

```sh
python3 scripts/build-local.py package --dist work/engineering/manual-dist
python3 scripts/build-local.py verify --dist work/engineering/manual-dist
python3 scripts/build-offline.py --dist work/engineering/manual-dist --output-dir work/engineering/manual-offline
```

Используйте свежий каталог назначения. Полный профиль создаёт его автоматически и сверяет восемь пакетов внутри ZIP. Верхнеуровневый SHA256SUMS полного прогона готов для публикации вместе с платформенными архивами и ZIP. Внутренний манифест `dist` дополнительно включает локальный архив исходников. Заметки текущего выпуска и полная [история изменений](../CHANGELOG.md) публикуются отдельно от инструкции для пользователя.

## Подпись пакетов для веб-обновления

Для публикации используйте Ed25519-ключ, чей открытый ключ совпадает с `packaging/update-public.pem`. Передайте путь к приватному ключу через `SDM_RELEASE_SIGNING_KEY` при полном прогоне. Храните приватный ключ вне репозитория и резервируйте его с ограниченным доступом.

```sh
SDM_RELEASE_SIGNING_KEY=/path/to/release-ed25519.pem python3 scripts/engineering.py full
```

Контроль SHA-256 в CLI-установщике продолжает действовать. Веб-обновление подтверждает подпись архива до распаковки. Подпись хранится в поле `SD` заголовка gzip и подтверждает SHA-256 исходного gzip-потока без этого поля. Обычные tar и gzip читают пакет. Без ключа локальная сборка создаёт пакеты для установки через CLI. Для веб-установки подходят подписанные пакеты с совпадающими платформой и архитектурой.

## Контроль регрессий

`bench-regression.py` сверяет SHA-256 базового OpenWrt amd64 архива с опубликованным значением и извлекает только ELF. Он чередует эталон и кандидата в трёх парных прогонах на одном Linux/WSL-хосте, выполняет 3 000 локальных UDP-запросов к HOSTS и 50 HTTP-запросов телеметрии панели на прогон. Сохраняет исходные замеры и медианы DNS QPS, p95 задержки обеих ролей, CPU, пикового RSS, измеренного PSS и размера ELF. Хеши позволяют связать отчёт с конкретными бинарниками. `--enforce` применяет пороги для времени, CPU, RSS и размера ELF. Пороги с абсолютным запасом учитывают гранулярность и шум малых измерений. QPS и PSS остаются диагностическими показателями.

Полная проверка также сравнивает размер каждого из восьми архивов с соответствующим архивом 0.6.9. Хеши опубликованных пакетов закреплены в `scripts/baselines/v0.6.9.sha256`. Допуск — большее из 64 КиБ и 5%. Пороги выбраны для локальной проверки существенных регрессий. При превышении повторите замер на незагруженной машине и сопоставьте сырые результаты. Loopback-профиль не моделирует нагрузку DoQ в WAN, память прошивки, многосуточную работу и конкуренцию нескольких клиентов. Эти сценарии измеряются отдельно на разрешённом стенде при работе над соответствующим изменением.
