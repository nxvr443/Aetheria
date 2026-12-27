# Справочник по CLI (Aetheria)

Справочник по командам `aetheria`.

## Синтаксис

```bash
./aetheria [command] [flags]
```

Основные глобальные флаги:

- `-c`, `--config <path>` — путь к файлу конфигурации
- `--log-level <debug|info|warn|error>` — уровень логирования
- `--webrtc-trace <file>` — запись трассировки WebRTC-пакетов
- `--webrtc-trace-max <int>` — лимит пакетов для трассировки

---

## Команды

### `quick-setup` (алиас: `init-pair`)

Генерирует пару `server.yaml` и `client.yaml`, самоподписанные ECDSA TLS-сертификаты и ссылку `aetheria://`:

```bash
# Автоопределение внешнего IPv4, UDP 3478, WebRTC-маскировка
./aetheria quick-setup --preset webrtc

# Указание домена и диапазона портов для port hopping
./aetheria quick-setup --ip vpn.example.com --preset webrtc --ports 20000-20050

# Кастомный SNI, пароль и установка systemd-службы (Linux)
sudo ./aetheria quick-setup --sni cloudflare.com --auth "MySuperPass123" --preset webrtc --service
```

Флаги:

- `--ip <string>` — IP или домен сервера (по умолчанию: автоопределение внешнего IPv4)
- `--preset <string>` — пресет (`webrtc` или `voice`; по умолчанию WebRTC на UDP `3478`)
- `--obfs <string>` — тип обфускации: `webrtc` или `none` (по умолчанию: `webrtc`)
- `--port <int>` — основной порт прослушивания (по умолчанию: `443`, с `--preset webrtc` — `3478`)
- `--ports <string>` — опциональный диапазон UDP-портов для port hopping (например, `20000-20050`)
- `--sni <string>` — маскировочный SNI-домен (по умолчанию: `bing.com`)
- `--auth <string>` — пароль клиента (по умолчанию: случайная hex-строка)
- `--strict` — молча отбрасывать неавторизованные / немаскированные пакеты (по умолчанию: `true`)
- `--dir <path>` — директория для сохранения файлов (по умолчанию: `.`)
- `--qr` — выводить QR-код в терминал (по умолчанию: `true`)
- `--service` — установить и включить systemd-службу на Linux (по умолчанию: `false`, нужен root)
- `--overwrite` — перезаписывать существующие файлы (по умолчанию: `false`)

---

### `service`

Управление systemd-службой на Linux:

```bash
sudo ./aetheria service install
sudo ./aetheria service install -c /etc/aetheria/server.yaml

sudo aetheria service status
sudo aetheria service logs
sudo aetheria service restart
sudo aetheria service stop
sudo aetheria service uninstall
```

---

### `server`

Запуск в режиме сервера:

```bash
./aetheria server -c /etc/aetheria/server.yaml
./aetheria server -c server.yaml --log-level debug
```

Основные секции `server.yaml`:

- `listen` — сокет прослушивания и опциональные диапазоны для port hopping (например, `:3478` или `:3478,20000-20050`)
- `obfs` — транспортная маскировка (`type: webrtc`, `strict: true`)
- `auth` — статическая авторизация (`password`, `userpass`, `http` или `command`)
- `tls` — пути к сертификату и приватному ключу (`cert`, `key`, `sniGuard`)
- `masquerade` — HTTP/proxy маскировка для TCP-запросов
- `trafficStats` — локальный HTTP/JSON Control API и веб-монитор (`listen`, `secret`, `hideReqAddr: true`)

---

### `client`

Запуск в режиме клиента (SOCKS5, HTTP-прокси и TUN на Linux / Windows / macOS):

```bash
./aetheria client -c client.yaml
./aetheria client -c client.yaml --qr
```

Поддерживает локальный SOCKS5, HTTP-прокси, TUN (включая `tun.route.excludeProcess` для исключения процессов), STUN-миграцию при прыжках портов и реактивный TOTP backup port hopping при заданном диапазоне портов.

---

### `share`

Генерирует ссылку `aetheria://` и опциональный QR-код из готового конфига:

```bash
./aetheria share -c client.yaml --qr
```

---

### `speedtest`

Тест пропускной способности и задержки внутри туннеля:

```bash
./aetheria speedtest -c client.yaml
```

---

### `version`

Выводит текущую версию и параметры сборки:

```bash
./aetheria version
```

---

## Control API и управление (`Aetheria-Panel`)

Встроенный Telegram-бот был удалён из ядра в версии `v2.2.0`, чтобы не перегружать транспортный бинарник.

При включённом `trafficStats` в `server.yaml` узел поднимает HTTP/JSON Control API (авторизация через заголовок `Authorization`):

- `GET /health` — статус узла, версия, `obfs`, `strict`, `hide_req_addr` и `uptime_sec`
- `GET /users`, `POST /users`, `DELETE /users/{id}` — динамическое управление пользователями в памяти (обновляет STUN-секреты и кикает отозванные сессии)
- `GET /traffic`, `GET /traffic/history`, `GET /online`, `GET /dump/streams`, `POST /kick` — телеметрия и список активных потоков (при `trafficStats.hideReqAddr: true` целевые адреса скрываются как `[redacted]`)

Для полноценной веб-панели, хранения базы пользователей, подписок и Telegram-бота используйте [`Aetheria-Panel`](https://github.com/nxvr443/Aetheria-Panel).
