# Команды MyProxy

[← Содержание](../README.md#содержание) · [Установка](install.md) · [Обновление](update.md)

Команды для панели выполняйте в Bash от `root` на входном VPS. [Если нет wget](install.md#установка-панели)

[Установка](#установка) · [Обновление](#обновление) · [Пароль](#сброс-пароля) · [Проверки](#проверки-без-установки) · [Журналы](#службы-и-журналы) · [Выходной VPS](#команды-для-выхода) · [Требования](#требования) · [Тесты](#для-разработчиков)

## Установка

[Перед установкой](install.md#подготовка) настройте AmneziaWG. На новом входе после установки выберите [выход по умолчанию](install.md#выбор-выхода).

```bash
bash <(wget -nv -O- https://github.com/itnos/myproxy/releases/latest/download/setup.sh)
```

## Обновление

[Обновить установленную панель](update.md#через-ssh) с сохранением настроек и пароля.

```bash
bash <(wget -nv -O- https://github.com/itnos/myproxy/releases/latest/download/setup.sh) --update
```

## Сброс пароля

Введите [новый пароль администратора](access.md#если-забыли-пароль) дважды по запросу установщика. После сброса все сеансы панели завершатся.

```bash
bash <(wget -nv -O- https://github.com/itnos/myproxy/releases/latest/download/setup.sh) --reset-password
```

## Проверки без установки

**Проверить AmneziaWG и порты**. На Mac та же проверка доступна в пункте **5** [установщика](install.md#установка-с-mac).

```bash
bash <(wget -nv -O- https://github.com/itnos/myproxy/releases/latest/download/setup.sh) --check-network
```

**Проверить загрузку и целостность файлов**.

```bash
bash <(wget -nv -O- https://github.com/itnos/myproxy/releases/latest/download/setup.sh) --check
```

## Службы и журналы

Состояние панели, туннелей и таймера сертификатов.

```bash
systemctl status myproxy-web myproxy-control myproxy-cert.timer nginx --no-pager
systemctl list-units 'mp-tunnel@*' 'myproxy-exit-*'
```

Журнал служб обновления, управления и сайта за последние 15 минут.

```bash
journalctl -u myproxy-update -u myproxy-control -u myproxy-web --since "15 minutes ago" --no-pager
```

Если панель недоступна, [проверьте порты и сообщения об ошибках](troubleshooting.md). Не публикуйте конфигурации, архивы, пароли и секретные ключи.

## Команды для выхода

Команду для **выходного VPS** выдаёт панель. Введите код приглашения по запросу установщика.

- [Подключение по приглашению](connect.md#по-приглашению) и [восстановление связи](connect.md#восстановление-связи).
- [Проверка IPv6 на выходном VPS](ipv6.md#проверка-в-консоли).
- [Смена способа подключения](servers.md#смена-способа-подключения) и [переезд на новый вход](migration.md).

## Требования

- **Входной VPS.** Debian 13 x86_64, systemd, TUN, сетевые пространства имён Linux, доступ `root`, публичный IPv4 на сетевом интерфейсе.
- **Загрузка компонентов.** Нужен доступ к GitHub, Debian, PyPI, Docker Hub и Alpine.
- **Прямое подключение.** Нужен IPv6 на обоих VPS.
- **Обратный IPv4.** Нужен двусторонний обмен UDP. Для приглашения выходной сервер также должен подключаться к входному по HTTPS.

[Установщик](../install.sh) находит работающую AmneziaWG. Если найдено несколько вариантов, выберите нужный порт. При несовпадении порта или неизвестной структуре VPN установка остановится. [Сценарий развёртывания](../panel/install.sh) сохраняет AmneziaWG.

Сертификаты выпускает и продлевает Certbot с принятием [условий Let's Encrypt](https://letsencrypt.org/repository/).

Для проверки доступности панели извне используйте другую сеть. Локальная проверка HTTPS не выявит ограничения хостинга.

## Для разработчиков

Для сборки установщика на Mac выполните в каталоге проекта `python3 panel/build.py ./setup-panel.command`.

Скрипт запуска из Latest содержит SHA-256 обоих установщиков. Для независимой проверки самого скрипта до запуска используйте контрольную сумму из доверенной копии выпуска. Зависимости перечислены в [panel/fetch_tools.py](../panel/fetch_tools.py).

<details>
<summary>Тесты на отдельном сервере Debian</summary>

Выполните от `root` в каталоге `panel` на сервере с установленными зависимостями.

```bash
python3 -B fetch_tools.py
python3 -B tests/test_panel.py
python3 -B tests/test_ingress.py
python3 -B tests/test_clients.py
python3 -B tests/test_keenetic.py
python3 -B tests/test_keenetic_sync.py
python3 -B tests/test_exits.py
python3 -B tests/test_exit_recovery.py
python3 -B tests/test_settings.py
python3 -B tests/test_update.py
python3 -B tests/test_watchdog.py
unshare -n python3 -B tests/test_features.py
unshare -n python3 -B tests/test_net.py
unshare -mn --propagation private python3 -B tests/test_pair.py
python3 -B tests/test_service_paths.py
unshare -n sh -ec 'ip link set lo up; python3 -B tests/test_ssh.py'
unshare -mn --propagation private python3 -B tests/test_shared.py
unshare -mn --propagation private python3 -B tests/test_reverse.py
```

</details>

QR-коды создаются в браузере с помощью [qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator) (MIT).

---

[↑ К началу](#команды-myproxy) · [Содержание](../README.md#содержание) · [Решение проблем →](troubleshooting.md)
