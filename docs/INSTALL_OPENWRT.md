# OpenWrt

Для адресов `h3://` проверьте исходящий UDP до указанного порта, по умолчанию 443. У DoQ и DoT порт по умолчанию 853, UDP и TCP соответственно. [Транспорты и проверка DNS-AI](SMART_DNS.md).

Нужны root, dnsmasq, UCI, procd и рабочий интернет/DNS. Поддерживаются ARM64, ARMv7 VFPv3-D16, MIPS LE/BE softfloat и amd64. Из распакованного подходящего пакета: `sh install.sh`. Панель: http://LAN_IP:8092/.

Файл: /usr/sbin/smartdns-manager. Службы: /etc/init.d/smartdns-dns и /etc/init.d/smartdns-manager. DNS-конфиг: /etc/smartdns.conf; данные: /etc/smartdns-manager/; владение установкой: /etc/smartdns-manager-install/owner.json.

dnsmasq сохраняет порт 53 и передаёт запросы на 127.0.0.1:5354. Исходные noresolv и серверы сохраняются; условные маршруты DNS остаются. После регистрации проверяется локальная служебная запись. При ошибке возвращается исходная конфигурация.

Полное удаление доступно в веб-панели, открытой по IP-адресу роутера, и в SSH через `/usr/sbin/smartdns-manager uninstall --yes`. Оно возвращает сохранённые настройки dnsmasq и удаляет службы и данные SmartDNS. С 0.7.3 при удалении запросы к штатному DNS не отправляются. Версии 0.6.x и новее обновляются через `sh install.sh --update` из нового пакета. Остальные способы описаны в [README](../README.md). Аппаратное испытание OpenWrt остаётся отдельной проверкой.
