# Быстрый старт (Aetheria)

Руководство по развёртыванию и базовой настройке узла Aetheria.

## 1. Установка и первый запуск

Скачайте готовый бинарник из [GitHub Releases](https://github.com/nxvr443/Aetheria/releases) или соберите из исходников:

```bash
git clone https://github.com/nxvr443/Aetheria.git
cd Aetheria

go build -trimpath -ldflags="-s -w" -o aetheria ./app
```

Сгенерируйте конфигурацию сервера и клиента:

```bash
./aetheria quick-setup --preset webrtc
```

Команда `quick-setup` выполняет следующие шаги:

1. Определяет внешний IPv4 сервера (через `ipify`, `icanhazip` или `ifconfig.me`).
2. Генерирует самоподписанные ECDSA TLS-сертификаты под `bing.com` (или указанный `--sni`) и считает `pinSHA256`.
3. Включает WebRTC-маскировку (`obfs.type: webrtc`, `strict: true`) на UDP `3478` (либо на порту/диапазоне из `--port` и `--ports`).
4. Сохраняет `server.yaml` и `client.yaml`.
5. Выводит ссылку `aetheria://` и QR-код в терминал.

Запустите сервер:

```bash
./aetheria server -c server.yaml
```

QR-код можно сразу отсканировать в [`Aetheria-Client-A`](https://github.com/nxvr443/Aetheria-Client-A) на Android, либо запустить `./aetheria client -c client.yaml` на ПК.

---

## 2. Когда указывать `--ip` и `--ports`

Оба флага опциональны:

- Без `--ip` внешний IPv4 определяется автоматически.
- Без `--ports` пресет `webrtc` слушает один UDP-порт `3478`. Добавление `--ports 20000-20050` включает userspace multi-port и миграцию / реактивный TOTP port hopping.

| Сценарий | Команда | Назначение |
| :--- | :--- | :--- |
| Домен или DDNS | `./aetheria quick-setup --ip vpn.example.com --preset webrtc` | Подключение клиентов по домену вместо IP |
| Прыжки по портам | `./aetheria quick-setup --preset webrtc --ports 20000-20050` | Userspace multi-port, STUN-миграция и TOTP port hopping |
| Несколько IP | `./aetheria quick-setup --ip 198.51.100.24 --preset webrtc` | Явный выбор нужного внешнего IP |
| Сервер за NAT | `./aetheria quick-setup --ip 203.0.113.50 --preset webrtc` | Внешний WAN IP роутера при пробросе портов |
| Локальный тест | `./aetheria quick-setup --ip 127.0.0.1 --preset webrtc` | Отладка клиента и сервера на одной машине |

---

## 3. Основные флаги `quick-setup`

- `--ip <string>` — IP или домен сервера (по умолчанию: автоопределение)
- `--preset <string>` — `webrtc` или `voice` (по умолчанию WebRTC на UDP `3478`)
- `--obfs <string>` — `webrtc` или `none` (по умолчанию: `webrtc`)
- `--sni <domain>` — маскировочный SNI-домен (по умолчанию: `bing.com`)
- `--port <int>` — основной порт прослушивания (по умолчанию: `443`, с `--preset webrtc` — `3478`)
- `--ports <string>` — опциональный диапазон UDP-портов для port hopping (например, `20000-20050`, до 512 доп. портов в userspace)
- `--auth <password>` — пароль клиента (по умолчанию: случайная 24-символьная hex-строка)
- `--dir <path>` — каталог для сохранения конфигов (по умолчанию: `.`)
- `--qr=false` — отключить вывод QR-кода
- `--service` — установить и запустить systemd-службу (Linux, нужен root)
- `--strict` — молча отбрасывать неавторизованные / немаскированные пакеты (по умолчанию: `true`)
- `--overwrite` — перезаписывать существующие файлы

---

## 4. Служба Systemd

Настройка и запуск systemd-службы одной командой:

```bash
sudo ./aetheria quick-setup --preset webrtc --service
```

Установка из уже готового `server.yaml`:

```bash
sudo ./aetheria service install
```

Команда копирует бинарник в `/usr/local/bin/aetheria`, конфиги и сертификаты в `/etc/aetheria/`, создаёт `/etc/systemd/system/aetheria.service` и включает автозапуск.

Управление службой:

```bash
sudo aetheria service status
sudo aetheria service logs
sudo aetheria service restart
sudo aetheria service stop
sudo aetheria service uninstall
```

Установка на чистый VPS в одну строку:

```bash
curl -fsSL https://raw.githubusercontent.com/nxvr443/Aetheria/main/scripts/install.sh | sudo bash
```

---

## 5. Панель управления и клиенты

- **Панель и Telegram-бот:** [`Aetheria-Panel`](https://github.com/nxvr443/Aetheria-Panel) — подключается к локальному `trafficStats` Control API (поддерживает `trafficStats.hideReqAddr: true`).
- **Android:** [`Aetheria-Client-A`](https://github.com/nxvr443/Aetheria-Client-A).
- **Windows GUI:** [`Aetheria-Client-W`](https://github.com/nxvr443/Aetheria-Client-W) — десктопный клиент на Wails v2 с режимами TUN и системного прокси, маршрутизацией v2 и `tun.route.excludeProcess`.
