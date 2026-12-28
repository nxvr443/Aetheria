<p align="center">
  <img src="logo.svg" alt="Aetheria Stealth QUIC Protocol" width="460">
</p>

<p align="center">
  <a href="README.md">English</a> | <b>Русский</b>
</p>

<p align="center">
  Форк Hysteria 2 поверх QUIC с транспортным слоем WebRTC (RFC 7983: STUN / DTLS 1.2 / SRTP).
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat-square&logo=go" alt="Go">
  <img src="https://img.shields.io/badge/Транспорт-QUIC%20%2F%20RFC%209000-00F5A0?style=flat-square" alt="QUIC">
  <img src="https://img.shields.io/badge/Слой%200-RFC%207983%20WebRTC-00F2FE?style=flat-square" alt="WebRTC">
  <img src="https://img.shields.io/badge/CC-Smart--Brutal-FF5252?style=flat-square" alt="Smart-Brutal">
  <img src="https://img.shields.io/badge/Лицензия-MIT-blue?style=flat-square" alt="License">
</p>

---

## Обзор

**Aetheria** — это форк Hysteria 2, который оборачивает QUIC-трафик в слой WebRTC по RFC 7983 (STUN, DTLS 1.2 через `pion/dtls/v3` и SRTP `AEAD_AES_128_GCM`). Проект рассчитан на сети, где обычный HTTP/3 поверх UDP/443 блокируется, активно пробится или шейпится, а также на нестабильные мобильные каналы (LTE/5G).

Вместо голого QUIC на порту 443 клиент и сервер мультиплексируют STUN, DTLS 1.2 и SRTP RTP-пакеты (маркировка VP8 PT 96 / Opus PT 111) на типичных VoIP-портах (`3478`, `19302` или заданный диапазон). Внутри SRTP работает стандартная Hysteria 2 поверх QUIC/HTTP/3.

Спецификация формата пакетов, лимитов и границ доверия вынесена в [PROTOCOL.md](PROTOCOL.md).

---

## Отличия от upstream Hysteria 2

| Область | Upstream Hysteria 2 | Aetheria |
| :--- | :--- | :--- |
| **Внешний транспорт** | Маскировка под HTTP/3 (UDP 443) | Фрейминг WebRTC по RFC 7983 (`STUN` + `DTLS 1.2` + `SRTP`) |
| **Активное зондирование** | Поведение HTTP/3 / TLS | Fail-closed гейт STUN `MESSAGE-INTEGRITY` с тихим дропом в режиме `strict` |
| **Контроль перегрузок** | Brutal (фиксированная скорость) | Smart-Brutal (демпфирование при потерях > 20% и скачках RTT) |
| **Несколько портов** | Один порт или правила фаервола ОС | Userspace multi-port router (без root, до 512 дополнительных портов) |
| **Долгие сессии** | Один SSRC/поток на всю сессию | Периодическая ротация SSRC/seq (аналог ICE Restart) и миграция портов без перехэндшейка |
| **Управление** | HTTP API статистики / CLI | Встроенный Telegram-бот и веб-дашборд трафика |

---

## Основные модули

### Слой WebRTC (`extras/webrtc/`)
- **Демультиплексирование по RFC 7983** на одном UDP-сокете: STUN (`0x00..0x03`), DTLS 1.2 (`0x14..0x3F`), SRTP/SRTCP (`0x80..0xBF`). Остальные пакеты в `strict`-режиме молча отбрасываются.
- **STUN-гейт и миграция**: секрет выводится через `HMAC-SHA256("aetheria-webrtc-stun-v1", password)`. Валидный `USERNAME` + `MESSAGE-INTEGRITY` позволяет менять порт без повторного DTLS. Per-IP лимиты (25 STUN/с, 15 DTLS/с, потолок 10 000 IP) защищают от амплификации и раздувания таблиц.
- **DTLS 1.2 и SRTP**: используется `pion/dtls/v3` с эфемерными self-signed ECDSA P-256 сертификатами, 32-байтным CSPRNG random (без префикса `gmt_unix_time`), GREASE-кортежами и экспортом ключей `use_srtp` (`SRTP_AEAD_AES_128_GCM`) с оценкой ROC и anti-replay окном.
- **Медиа-фрейминг и трассировка**: объёмный трафик помечается как VP8 (PT 96), мелкие служебные/DNS-пакеты — как Opus (PT 111), периодически отправляются RTCP SR/RR и TWCC feedback. В `wiretrace.go` есть встроенный разборщик пакетов для проверки ClientHello, GREASE, энтропии и SRTCP.

> Примечание: Layer 0 DTLS не использует SDP-отпечаток или цепочку CA и работает с `WithInsecureSkipVerify(true)`. Криптографическая аутентификация сервера от MITM выполняется на Layer 1 (QUIC TLS).

### Smart-Brutal (`core/internal/congestion/brutal/`)
- Оценивает качество канала в скользящем 5-секундном окне (минимум 50 сэмплов).
- При `ACK rate < 0.80` (потери > 20%) эффективный темп плавно снижается с `1.0x` до `0.40x` вместо разгона канала.
- При `minRTT > 10ms`, `smoothedRTT > 2.5 * minRTT` и `smoothedRTT > 120ms` дополнительно применяется множитель `0.85x` для разгрузки очереди.

### Userspace Multi-Port Router (`app/internal/firewall/`)
- Слушает набор UDP-портов прямо в userspace (до 512 дополнительных) без root и `iptables`/`nftables`.
- Таблица маршрутизации ограничена 4096 записями с вытеснением по TTL и самой старой записи, чтобы флуд не сбрасывал активных клиентов.

### Администрирование, Control API и мониторинг (`app/cmd/dynamic_auth.go`, `extras/trafficlogger/`)
- HTTP/JSON Control API с проверкой заголовка `Authorization` через constant-time сравнение: `/health`, `/traffic`, `/traffic/history`, `/online`, `/dump/streams`, `/kick` и динамическое управление пользователями (`GET /users`, `POST /users`, `DELETE /users/{id}`).
- Опция `trafficStats.hideReqAddr: true` скрывает домены и IP назначений (`[redacted]`) прямо на уровне ядра в ответах `/dump/streams` (JSON и `text/plain`).
- Добавление или удаление пользователей обновляет STUN-секреты WebRTC в памяти без перезапуска сервера.
- Отдельная панель управления с веб-интерфейсом, хранилищем на диске, режимом приватности и управляемым Telegram-ботом: [`Aetheria-Panel`](https://github.com/nxvr443/Aetheria-Panel).
- Встроенный Telegram-бот удалён в `v2.2.0` — для управления ботом и пользователями используйте [`Aetheria-Panel`](https://github.com/nxvr443/Aetheria-Panel). Минимальный HTML-дашборд оставлен на локальном порту статистики.

---

## Быстрый старт (сервер)

### Скачать готовый бинарник
```bash
# Linux amd64 (для ARM замените amd64 на arm64)
curl -fSL -o aetheria https://github.com/nxvr443/Aetheria/releases/latest/download/aetheria-linux-amd64
chmod +x aetheria
```

Или собрать из исходников: `git clone https://github.com/nxvr443/Aetheria.git && cd Aetheria && go build -trimpath -ldflags="-s -w" -o aetheria ./app`

### Автоматическая настройка
`quick-setup` определяет публичный IPv4, создаёт TLS-сертификаты, записывает `server.yaml`, выводит ссылку `aetheria://` и QR-код в терминале:

```bash
# Настройка и установка службы systemd:
sudo ./aetheria quick-setup --preset webrtc --service

# Ручной запуск:
./aetheria quick-setup --preset webrtc
./aetheria server -c server.yaml

# Установка в одну команду на чистый Linux VPS:
curl -fsSL https://raw.githubusercontent.com/nxvr443/Aetheria/main/scripts/install.sh | sudo bash
```

### Docker (`ghcr.io`)
```bash
# Запуск через Docker Compose (ожидает ./server.yaml и ./certs):
docker compose up -d

# Или напрямую:
docker run -d --name aetheria --restart unless-stopped --network host \
  -v $(pwd)/server.yaml:/etc/aetheria/server.yaml:ro \
  -v $(pwd)/certs:/etc/aetheria/certs:ro \
  ghcr.io/nxvr443/aetheria:latest
```

---

## Документация

- [PROTOCOL.md](PROTOCOL.md) — спецификация протокола, лимиты и границы доверия.
- [Быстрый старт и развёртывание](docs/ru/QUICKSTART.md) — автоопределение, `--ip`, служба systemd и мультипорт.
- [Справочник CLI](docs/ru/CLI.md) — описание команд `quick-setup`, `server`, `client`, `share`, `speedtest` и бота.

---

### Пример `server.yaml`

```yaml
listen: :3478

obfs:
  type: webrtc
  strict: true

auth:
  type: password
  password: "ВАШ_НАДЁЖНЫЙ_ПАРОЛЬ"

tls:
  cert: server.crt
  key: server.key

bot:
  enabled: true
  token: "ТОКЕН_ВАШЕГО_ТЕЛЕГРАМ_БОТА"
  admin_ids:
    - 123456789
```

---

## Клиенты

- **Android ([`Aetheria-Client-A`](https://github.com/nxvr443/Aetheria-Client-A))**: Kotlin + Jetpack Compose с userspace TUN-стеком gVisor.
- **Windows GUI ([`Aetheria-Client-W`](https://github.com/nxvr443/Aetheria-Client-W))**: десктопный клиент на Wails v2 с режимами TUN и системного прокси, маршрутизацией v2 и нативным обходом по процессу (`tun.route.excludeProcess`).
- **CLI**: бинарник на Go из этого же репозитория для Linux, Windows и macOS.

---

## Star History

<a href="https://www.star-history.com/?repos=nxvr443%2Faetheria&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=nxvr443/aetheria&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=nxvr443/aetheria&type=date&legend=top-left" />
   <img alt="Star History Chart" src="https://api.star-history.com/chart?repos=nxvr443/aetheria&type=date&legend=top-left" />
 </picture>
</a>

---

## Поддержать проект

- **USDT (TRC-20):** `TVi5b9ioysW1kfhqiCb3ReY1VWQzkzSzFs`
- **USDT (TON):** `UQDL0nQNi9xhM1cCHO74zKY2mTitE61KFcYGGr4u22cPDDSq`
- **XMR (Monero):** `46Z6K6aZgXhJdA3bgZyX2UAQ6Pm3XeZHH5KSnDv8DAxdbEytJCpuYLdhcLT7S3k7h9P8bu4LeKSp2RprCNRfBwS9R3Xqvtp`

---

## Лицензия

[MIT License](LICENSE.md).
