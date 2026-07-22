# WARP ↔ AmneziaWG 2.0 — Генератор конфигураций

Python-утилита для массовой генерации конфигурационных файлов Cloudflare WARP для WireGuard и AmneziaWG 2.0. Регистрирует устройства через WARP API и создаёт готовые `.conf` файлы для импорта в клиент.

## Возможности

- ✅ Регистрация устройств через Cloudflare WARP API (без официального клиента)
- ✅ Генерация конфигов WireGuard и AmneziaWG 2.0
- ✅ Массовая генерация (1–100+ конфигов за один запуск)
- ✅ Обфускация AmneziaWG 2.0 (Jc/Jmin/Jmax, I1 CPS-сигнатура)
- ✅ Автоматическая обработка rate limit (429)
- ✅ Настраиваемые endpoint, порт, DNS
- ✅ Упаковка результатов в ZIP
- ✅ Совместимость с Windows и Linux

---

## Установка

### Требования

- Python 3.8+
- pip

### Установка зависимостей

```bash
pip install -r requirements.txt
```

Зависимости:

| Пакет | Назначение |
|-------|-----------|
| `requests` | HTTP-запросы к WARP API |
| `pynacl` | Генерация X25519 ключей |
| `click` | CLI-интерфейс (для `src/main.py`) |
| `pydantic` | Валидация моделей данных |
| `tomli` | Чтение TOML-конфигурации |

---

## Быстрый старт

### 1. Одиночная регистрация

```bash
python single_register.py --mode wgcf
```

Результат в папке `output/`:
```
output/
├── warp_account.json       ← данные аккаунта
├── warp-wireguard.conf     ← для WireGuard
└── warp-amneziawg.conf     ← для AmneziaWG 2.0
```

### 2. Массовая генерация

```bash
# 15 AmneziaWG конфигов
python batch_register.py 15

# 30 конфигов с упаковкой в ZIP
python batch_register.py 30 --zip configs.zip

# 10 WireGuard конфигов (без обфускации)
python batch_register.py 10 --format wireguard
```

Результат в папке `output/`:
```
output/
├── warp-01-awg.conf
├── warp-02-awg.conf
├── ...
├── warp-15-awg.conf
└── configs.zip             ← если указан --zip
```

---

## Использование

### single_register.py — одиночная регистрация

Регистрирует одно устройство и генерирует WireGuard + AmneziaWG конфиги.

```bash
python single_register.py [ОПЦИИ]
```

**Опции:**

| Опция | По умолчанию | Описание |
|-------|-------------|----------|
| `--mode` | `wgcf` | Режим регистрации: `wgcf` или `vauth` |
| `--output` | `output` | Каталог для сохранения файлов |
| `--model` | `PC` | Идентификатор платформы |
| `--locale` | `en_US` | Локаль устройства |

**Примеры:**

```bash
# Регистрация в режиме wgcf (рекомендуется)
python single_register.py --mode wgcf

# Регистрация в режиме vauth
python single_register.py --mode vauth

# Сохранить в другую папку
python single_register.py --output my_configs
```

**Режимы регистрации:**

| Режим | API версия | CF-Client-Version | TLS | Описание |
|-------|-----------|-------------------|-----|----------|
| `wgcf` | `v0a1922` | `a-6.3-1922` | 1.2 | На основе wgcf, стабильно работает |
| `vauth` | `v0a2158` | `a-6.10-2158` | 1.3 | На основе Vauth/warp, альтернатива |

---

### batch_register.py — массовая генерация

Регистрирует N устройств и генерирует конфиги для каждого.

```bash
python batch_register.py КОЛИЧЕСТВО [ОПЦИИ]
```

**Опции:**

| Опция | По умолчанию | Описание |
|-------|-------------|----------|
| `count` | — | Количество конфигов (обязательно) |
| `--mode` | `wgcf` | Режим: `wgcf` или `vauth` |
| `--format` | `amneziawg` | Формат: `amneziawg` или `wireguard` |
| `--delay` | `5` | Пауза между регистрациями (сек) |
| `--prefix` | `warp` | Префикс имён файлов |
| `--output` | `output` | Каталог для сохранения |
| `--endpoint` | — | Переопределить endpoint (например `162.159.192.1:4500`) |
| `--port` | — | Переопределить порт (`4500`, `2408`, `500`, `880`, `8854`) |
| `--zip` | — | Упаковать результаты в ZIP |
| `--save-json` | выкл | Сохранять JSON-файлы аккаунтов |
| `--retry-on-error` | выкл | Повторять регистрацию при ошибке |

**Примеры:**

```bash
# 15 AmneziaWG конфигов
python batch_register.py 15

# 50 конфигов с паузой 10 сек и ZIP
python batch_register.py 50 --delay 10 --zip all_configs.zip

# 20 WireGuard конфигов
python batch_register.py 20 --format wireguard

# 10 конфигов с кастомным endpoint (если DNS заблокирован)
python batch_register.py 10 --endpoint 162.159.192.1:4500

# 10 конфигов с другим портом
python batch_register.py 10 --port 2408

# 30 конфигов с сохранением JSON и ZIP
python batch_register.py 30 --save-json --zip results.zip

# 100 конфигов (потребует подтверждения, ~10 минут)
python batch_register.py 100 --delay 5 --zip batch.zip
```

---

### debug_registration.py — отладка регистрации

Скрипт для тестирования разных режимов и версий API. Полезен если регистрация не работает.

```bash
# Перебрать все версии API
python debug_registration.py --try-all-versions

# Тест с конкретной версией
python debug_registration.py --api-version 0.1922 --wait 60
```

---

## Структура конфига AmneziaWG 2.0

```ini
[Interface]
PrivateKey = <приватный ключ>
Address = 172.16.0.2, 2606:4700:110:...    ← без /32, /128
DNS = 1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001
MTU = 1280
Jc = 17         ← количество junk-пакетов (обфускация)
Jmin = 493       ← мин. размер junk-пакета
Jmax = 939       ← макс. размер junk-пакета
S1 = 0          ← WARP-совместимые значения
S2 = 0
S3 = 0
S4 = 0
H1 = 1          ← WARP-совместимые значения
H2 = 2
H3 = 3
H4 = 4
I1 = <b 0x...>  ← CPS-сигнатура (DNS-запрос, AWG 2.0)

[Peer]
PublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=
AllowedIPs = 0.0.0.0/0                        ← только IPv4
Endpoint = engage.cloudflareclient.com:4500   ← порт 4500 (не 2408)
PersistentKeepalive = 25
```

### Важные параметры

| Параметр | Значение | Почему |
|----------|----------|--------|
| **Endpoint порт** | `4500` | Порт 2408 часто заблокирован провайдерами |
| **Jc/Jmin/Jmax** | `17/493/939` | С нулями обфускация отключена, DPI блокирует |
| **I1** | CPS DNS-запрос | Маскирует начало соединения под DNS-трафик |
| **S1-S4** | `0` | WARP-совместимые значения |
| **H1-H4** | `1,2,3,4` | WARP-совместимые значения |
| **AllowedIPs** | `0.0.0.0/0` | Только IPv4 (WARP не маршрутизирует IPv6) |
| **DNS** | IPv4 + IPv6 | Полный набор Cloudflare DNS |
| **MTU** | `1280` | Минимальный для совместимости |
| **PersistentKeepalive** | `25` | Поддержание туннеля активным |

---

## Альтернативные endpoints

Если `engage.cloudflareclient.com` не работает (DNS заблокирован), используйте IP напрямую:

```bash
python batch_register.py 15 --endpoint 162.159.192.1:4500
python batch_register.py 15 --endpoint 162.159.195.1:4500
python batch_register.py 15 --endpoint 188.114.97.1:4500
python batch_register.py 15 --endpoint 188.114.99.1:4500
```

## Альтернативные порты

Если порт 4500 не работает, попробуйте другие:

```bash
python batch_register.py 15 --port 2408    # wgcf default
python batch_register.py 15 --port 500     # IKE/IPsec
python batch_register.py 15 --port 880
python batch_register.py 15 --port 8854
python batch_register.py 15 --port 1701    # L2TP
```

---

## Структура проекта

```
warp-amwg-generator/
├── README.md                    ← этот файл
├── requirements.txt             ← Python-зависимости
├── setup.py                      ← setup для pip install
├── pyproject.toml               ← конфигурация проекта
├── config/
│   └── settings.toml             ← настройки (API, сеть, WireGuard)
├── src/                          ← основной модуль (CLI)
│   ├── __init__.py
│   ├── main.py                   ← CLI: register, generate
│   ├── registration.py           ← логика регистрации
│   ├── config_generator.py       ← генерация .conf файлов
│   ├── models.py                  ← модели данных
│   ├── exceptions.py              ← исключения
│   ├── logger.py                  ← логирование
│   ├── validator.py               ← валидация
│   └── utils.py                   ← утилиты
├── tests/                        ← unit-тесты
│   ├── __init__.py
│   ├── test_registration.py
│   ├── test_config_generator.py
│   └── test_validator.py
├── examples/                     ← примеры конфигов
│   ├── wireguard_example.conf
│   ├── amneziawg_example.conf
│   └── amneziawg_custom_server_example.conf
├── output/                       ← результаты (создаётся автоматически)
│   └── .gitkeep
├── single_register.py            ← одиночная регистрация (рекомендуется)
├── batch_register.py             ← массовая генерация (рекомендуется)
└── debug_registration.py        ← отладка регистрации
```

### Что использовать?

| Скрипт | Назначение |
|--------|-----------|
| **`single_register.py`** | Один конфиг — быстро и просто |
| **`batch_register.py`** | Много конфигов — массовая генерация |
| `debug_registration.py` | Отладка если регистрация не работает |
| `src/main.py` | CLI-модуль с командами `register` и `generate` |

---

## Устранение проблем

### Регистрация не работает (HTTP 400)

```bash
# Проверить другой режим
python single_register.py --mode vauth

# Отладка всех версий
python debug_registration.py --try-all-versions
```

### Регистрация не работает (HTTP 429 — rate limit)

Подождите 60 секунд и повторите. Для массовой генерации увеличьте задержку:

```bash
python batch_register.py 15 --delay 20
```

### Конфиг не подключается

1. Попробуйте другой порт: `--port 2408` или `--port 500`
2. Попробуйте IP вместо hostname: `--endpoint 162.159.192.1:4500`
3. Проверьте, что используете клиент **AmneziaWG** (не обычный WireGuard)
4. Убедитесь, что версия клиента поддерживает AWG 2.0 (≥ 4.8.12.9)

### Нет интернета после подключения

1. Проверьте DNS: в конфиге должны быть `1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001`
2. Проверьте AllowedIPs: должен быть `0.0.0.0/0` (только IPv4)
3. Проверьте PersistentKeepalive: должен быть `25`

---

## Где скачать клиент AmneziaWG

- **Windows:** [github.com/amnezia-vpn/amneziawg-windows/releases](https://github.com/amnezia-vpn/amneziawg-windows/releases)
- **Android:** [Google Play](https://play.google.com/store/apps/details?id=org.amnezia.awg)
- **iOS:** [App Store](https://apps.apple.com/app/amneziawg/id6478942983)
- **Android APK:** [github.com/amnezia-vpn/amneziawg-android/releases](https://github.com/amnezia-vpn/amneziawg-android/releases)

---

## Лицензия

MIT — только для образовательных целей и использования в рамках условий обслуживания Cloudflare WARP.

## Благодарности

- [ViRb3/wgcf](https://github.com/ViRb3/wgcf) — исходный код регистрации WARP
- [HereIamGosu/amnezia-config-gen](https://github.com/HereIamGosu/amnezia-config-gen) — параметры AmneziaWG 2.0
- [badafans/warp-reg](https://github.com/badafans/warp-reg) — документация WARP API
