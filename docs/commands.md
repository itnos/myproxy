# Команды MyProxy

[← Содержание](../README.md#содержание) · [Установка](install.md) · [Обновление](update.md)

Выполняйте по **одной** команде в зависимости от задачи. Для установки, обновления, сброса пароля и проверок нужен Bash на входном VPS. Войдите по SSH как `root`. Если нет `wget`, [выберите другой способ загрузки](install.md#установка-панели).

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

Состояние веб-службы, управления и сертификата на входном VPS.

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

Команду для **выходного VPS** скопируйте в панели в окне нужного действия. Код приглашения вводите отдельно, только по запросу.

- [Подключение по приглашению](connect.md#по-приглашению) и [восстановление связи](connect.md#восстановление-связи).
- [Проверка IPv6 на выходном VPS](ipv6.md#проверка-в-консоли).
- [Смена способа подключения](servers.md#смена-способа-подключения) и [переезд на новый вход](migration.md).

## Требования

Поддерживается Debian 13 x86_64 с systemd, TUN, правами root, сетевыми пространствами имён Linux и публичным IPv4 на интерфейсе. Нужен доступ к GitHub, Debian, PyPI, при загрузке компонентов также к Docker Hub и Alpine. Для прямого режима нужен IPv6 на обеих сторонах. Для обратного IPv4 нужен двусторонний обмен UDP. При установке по приглашению также нужен доступ по HTTPS с выхода ко входу. Если ответные пакеты не доходят, обратный режим не сможет установить туннель.

Сертификаты выпускает и продлевает Certbot с принятием [условий Let's Encrypt](https://letsencrypt.org/repository/).

[Установщик](../install.sh) проверяет работу VPN и выбирает его по доступным настройкам. При нескольких вариантах предлагается выбор по порту. Неизвестная структура или несовпадение сохранённого порта останавливает установку. [Сценарий развёртывания](../panel/install.sh) не переустанавливает AmneziaWG. Для сборки универсального установщика на Mac выполните в каталоге исходников релиза `python3 panel/build.py ./setup-panel.command`.

Содержимое межсерверного трафика шифруется. Адреса узлов и объём обмена могут быть видны оператору сети. Для проверки HTTPS с Mac используется системный curl. На самом VPS нельзя гарантированно проверить внешние ограничения хостинга. Получение нового сертификата подтверждает проверку HTTP на тот момент. Проверка HTTPS с сервера проверяет только локальный ответ сайта.

## Для разработчиков

Скрипт запуска из Latest содержит SHA-256 обоих установщиков. Для независимой проверки самого скрипта до запуска используйте контрольную сумму из доверенной копии выпуска. Зависимости перечислены в [panel/fetch_tools.py](../panel/fetch_tools.py).

<details>
<summary>Запуск тестов на отдельном тестовом сервере Debian</summary>

Сетевые тесты в `panel/tests` используют изолированные пространства имён. Для запуска на отдельном тестовом Debian с зависимостями перейдите в `panel` и выполните от root следующие команды.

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

Для создания QR-кодов в браузере используется [qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator) по лицензии MIT. Код включён в admin.js. Запросов к внешним генераторам QR нет.

---

[↑ К началу](#команды-myproxy) · [Содержание](../README.md#содержание) · [Решение проблем →](troubleshooting.md)
