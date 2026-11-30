# Источники HOSTS

Проверка структуры репозиториев выполнена 10 ноября 2026. Прямые URL проходят отдельный live-аудит в `tests/sources_test.go`; результаты отражены в `TEST_REPORT.md`.

| Каталог | URL | По умолчанию | Условия |
|---|---|---|---|
| RussiaFancyLists Smart | https://raw.githubusercontent.com/Noktomezo/RussiaFancyLists/main/lists/hosts/smart-no-crutch.hosts | Включён | MIT |
| GeoHide, нормализованный вариант RussiaFancyLists | https://raw.githubusercontent.com/Noktomezo/RussiaFancyLists/main/lists/hosts/geohide-no-crutch.hosts | Выключен | MIT RussiaFancyLists |
| ImMALWARE | https://raw.githubusercontent.com/ImMALWARE/dns.malw.link/master/hosts | Выключен | MIT |

`smart.hosts` и `combined.hosts` находятся в том же каталоге RussiaFancyLists. Они также содержат дополнительные системные «костыли»; для Smart DNS предпочтителен `smart-no-crutch.hosts`. Combined смешивает больше наборов; включать его вместе с другим провайдером без понимания приоритетов не стоит. Их можно добавить как пользовательский HTTPS URL.

В [Internet-Helper/GeoHideDNS](https://github.com/Internet-Helper/GeoHideDNS) найдены `hosts/hosts`, `hosts/eu/hosts`, `hosts/us/hosts`; README содержит отметку о разработке. Файла LICENSE на проверенном снимке нет. Поэтому оригинальные GeoHide-данные не включены в установочные архивы, а каталог предлагает лицензированный HOSTS-вариант RussiaFancyLists. Пользователь может самостоятельно добавить оригинальный URL, например `https://raw.githubusercontent.com/Internet-Helper/GeoHideDNS/main/hosts/eu/hosts`, учитывая условия оператора.

У ImMALWARE актуальная ветка **master**, не main. Исходный HOSTS включает системные записи и блокировочные адреса 0.0.0.0. Системные localhost-записи пропускаются; специальные IP по умолчанию исключаются из автоматических прокси-правил. Включение `allow_special` разрешает их явно. Неверный IP или домен отклоняет файл целиком.

Кэш привязан одновременно к URL источника и SHA-256. После изменения URL старые данные не используются для нового адреса. Сетевой сбой сохраняет последнюю рабочую версию того же URL.

Для своего файла загрузите HOSTS в настройках под именем `my-hosts`, затем создайте источник с URL `local:my-hosts`. Имя ограничено буквами a–z, цифрами, `_` и `-`; выхода из каталога imports нет.

Список определяет только адрес назначения. Работоспособность внешнего прокси, SNI-маршрутизация и доступ к сервису остаются ответственностью поставщика. Публичный DoH показывает обычные IP и не превращает их в адреса Smart DNS-прокси.

Уведомления MIT помещены в `third_party/licenses` и в пакеты. Включённый начальный снимок — RussiaFancyLists, без скачивания при установке.
