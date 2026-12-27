# MyProxy

[Установка](#установка) · [Обновление](#обновление) · [Содержание](#содержание) · [Команды](docs/commands.md) · [Последний выпуск](https://github.com/itnos/myproxy/releases/latest)

MyProxy помогает выбрать выходной сервер для каждого клиента VPN, сайта или IP-адреса.

Выполните нужную команду в Bash от `root` на входном сервере с AmneziaWG. Обе команды загружают последний стабильный выпуск.

<a name="шаг-2-установите-myproxy-на-первый-сервер"></a>

## Установка

```bash
bash <(wget -nv -O- https://github.com/itnos/myproxy/releases/latest/download/setup.sh)
```

На новом сервере интернет через VPN заработает после [выбора выхода](docs/install.md#выбор-выхода).

[Пошаговая установка и первый вход](docs/install.md) · [Установка с Mac](docs/install.md#установка-с-mac)

<a name="обновление-myproxy-с-телефона-или-компьютера"></a><a name="обновление-через-ssh-без-входа-на-сайт"></a>

## Обновление

```bash
bash <(wget -nv -O- https://github.com/itnos/myproxy/releases/latest/download/setup.sh) --update
```

Вверху панели нажмите [**Доступно обновление MyProxy**](docs/update.md#из-панели), прочитайте описание и выберите **Установить**.

[Как обновить и проверить версию](docs/update.md) · [Сделать резервную копию](docs/backup.md#скачать-копию)

## Содержание

### Панель управления

- [Установка с нуля](docs/install.md) · [Обновление из панели или по SSH](docs/update.md)
- [Вход и сеансы](docs/access.md) · [Сменить пароль](docs/access.md#сменить-пароль) · [Забыли пароль](docs/access.md#если-забыли-пароль)
- [Домен панели и порт VPN](docs/domain.md)

### Серверы и выходы

- [Добавить сервер](docs/connect.md) · [IPv6 через SSH](docs/ipv6.md) · [Обратное подключение по IPv4](docs/connect.md#обратное-подключение-по-ipv4)
- [Импортировать конфиг или подписку](docs/import.md) · [Обновить подписку](docs/import.md#обновление-подписки)
- [Доступ по SSH](docs/ssh.md) · [Статусы серверов](docs/servers.md) · [Восстановить IPv4](docs/connect.md#восстановление-связи)
- [Два подключения к одному VPS](docs/servers.md#два-подключения-к-одному-vps) · [Сменить способ подключения](docs/servers.md#смена-способа-подключения)
- [Назначить выход клиенту](docs/exits.md) · [Настроить резерв для выхода, правила или DNS](docs/failover.md)

### Клиенты и устройства

- [Создать клиента Amnezia](docs/clients.md) · [Профиль администратора](docs/clients.md#профиль-администратора) · [Скачать конфиг](docs/clients.md#конфиг-существующего-клиента)
- [Выдать подписку Xray для Happ](docs/xray.md) · [Передать конфиг по одноразовой ссылке](docs/clients.md#одноразовая-ссылка)
- [Подключить Keenetic](docs/keenetic.md) · [Синхронизировать списки](docs/keenetic.md#синхронизация-списков) · [Обновить DNS](docs/keenetic.md#обновление-dns)

### Маршрутизация

- [Выбрать готовые списки и настроить автообновление](docs/rules.md#готовые-списки) · [Каталог сервисов](https://github.com/itnos/myproxy-lists)
- [Списки доменов, IP и подсетей](docs/rules.md) · [Персональные и общие правила](docs/rules.md#персональные-и-общие-правила)
- [Устранить совпадения в списках](docs/rules.md#совпадения-в-списках) · [Проверить маршрут сайта](docs/check-route.md)
- [Если правило не подошло](docs/routing.md) · [Скрытые домены и ECH](docs/routing.md#проверка-ech)

### Обслуживание

- [Трафик и нагрузка](docs/monitoring.md) · [Уведомления в Telegram](docs/monitoring.md#уведомления-в-telegram)
- [Резервная копия и восстановление](docs/backup.md) · [Вернуть клиента](docs/backup.md#вернуть-клиента) · [Переезд на новый сервер](docs/migration.md)
- [Решение проблем](docs/troubleshooting.md) · [Порты](docs/troubleshooting.md#порты) · [Команды и журналы](docs/commands.md)
