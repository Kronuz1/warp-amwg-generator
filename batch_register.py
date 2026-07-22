#!/usr/bin/env python3
"""
batch_register.py — массовая генерация конфигураций WARP / AmneziaWG.

Регистрирует N аккаунтов WARP и генерирует для каждого отдельный .conf файл.
Между регистрациями выдерживается пауза для предотвращения rate limit.

Использование:
  python batch_register.py 15                       # 15 конфигов (режим wgcf)
  python batch_register.py 10 --mode vauth            # 10 конфигов (режим vauth)
  python batch_register.py 20 --delay 20              # 20 конфигов, пауза 20 сек
  python batch_register.py 5 --format wireguard       # 5 WireGuard конфигов
  python batch_register.py 10 --prefix myvpn          # имена: myvpn-01.conf ...
  python batch_register.py 15 --zip results.zip       # упаковать в ZIP

Особенности:
  - Автоматическая задержка между регистрациями (по умолчанию 15 сек)
  - При rate limit (429) — автоматическое ожидание 60 сек и повтор
  - При ошибке 400 — переход к следующему аккаунту
  - Прогресс в реальном времени (N/M, успешно/ошибки)
  - Итоговая статистика
  - Опциональная упаковка в ZIP
"""

import argparse
import base64
import json
import os
import random
import ssl
import string
import sys
import time
import zipfile
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

try:
    from nacl.public import PrivateKey
except ImportError:
    print("✗ PyNaCl не установлен: pip install pynacl")
    sys.exit(1)


# ─── Конфигурация режимов (из single_register.py) ───────────────────

MODES = {
    "wgcf": {
        "api_version": "v0a1922",
        "cf_client_version": "a-6.3-1922",
        "use_empty_install_id": True,
        "include_type": True,
        "tls_version": "1.2",
    },
    "vauth": {
        "api_version": "v0a2158",
        "cf_client_version": "a-6.10-2158",
        "use_empty_install_id": False,
        "include_type": False,
        "tls_version": "1.3",
    },
}


# ─── Утилиты ─────────────────────────────────────────────────────────

def generate_keypair():
    private = PrivateKey.generate()
    public = private.public_key
    return (
        base64.b64encode(bytes(private)).decode("ascii"),
        base64.b64encode(bytes(public)).decode("ascii"),
    )


def random_string(length):
    chars = string.ascii_letters + string.digits
    return "".join(random.choice(chars) for _ in range(length))


def get_timestamp():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def build_install_id():
    return random_string(22)


def build_fcm_token(install_id):
    return f"{install_id}:APA91b{random_string(134)}"


# ─── Регистрация одного аккаунта ───────────────────────────────────────

def register_one(mode_name, model="PC", locale="en_US", max_retries=3):
    """Регистрация одного устройства. Возвращает (ok, result_dict, error_text)."""
    mode = MODES[mode_name]
    api_version = mode["api_version"]
    cf_version = mode["cf_client_version"]

    private_key, public_key = generate_keypair()
    tos = get_timestamp()

    if mode["use_empty_install_id"]:
        install_id = ""
        fcm_token = ""
        serial_number = ""
    else:
        install_id = build_install_id()
        fcm_token = build_fcm_token(install_id)
        serial_number = install_id

    body = {
        "key": public_key,
        "install_id": install_id,
        "fcm_token": fcm_token,
        "tos": tos,
        "model": model,
        "serial_number": serial_number,
        "locale": locale,
    }
    if mode["include_type"]:
        body["type"] = "Android"

    url = f"https://api.cloudflareclient.com/{api_version}/reg"
    headers = {
        "User-Agent": "okhttp/3.12.1",
        "CF-Client-Version": cf_version,
        "Content-Type": "application/json",
    }

    body_json = json.dumps(body, separators=(',', ':'))
    body_bytes = body_json.encode("utf-8")

    # Настройка TLS
    if mode["tls_version"] == "1.2":
        ssl_context = ssl.create_default_context()
        ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2
        ssl_context.maximum_version = ssl.TLSVersion.TLSv1_2
    else:
        ssl_context = ssl.create_default_context()
        ssl_context.minimum_version = ssl.TLSVersion.TLSv1_3
        ssl_context.maximum_version = ssl.TLSVersion.TLSv1_3

    for attempt in range(max_retries):
        try:
            if HAS_REQUESTS:
                resp = requests.post(url, data=body_bytes, headers=headers, timeout=(10, 30))
                status_code = resp.status_code
                text = resp.text
            else:
                import urllib.request
                import urllib.error
                req = urllib.request.Request(url, data=body_bytes, headers=headers, method="POST")
                try:
                    with urllib.request.urlopen(req, timeout=30, context=ssl_context) as r:
                        status_code = r.status
                        text = r.read().decode("utf-8")
                except urllib.error.HTTPError as e:
                    status_code = e.code
                    text = e.read().decode("utf-8", errors="replace")
        except Exception as e:
            return False, None, str(e)

        if status_code in (200, 201):
            data = json.loads(text)
            config = data.get("config", {})
            peers = config.get("peers", [])
            addresses = config.get("interface", {}).get("addresses", {})
            peer = peers[0] if peers else {}
            endpoint_obj = peer.get("endpoint", {})

            result = {
                "id": data.get("id", ""),
                "private_key": private_key,
                "client_public_key": public_key,
                "server_public_key": peer.get("public_key", ""),
                "ipv4_address": addresses.get("v4", ""),
                "ipv6_address": addresses.get("v6", ""),
                "endpoint": endpoint_obj.get("host", endpoint_obj.get("v4", "")),
                "account_type": data.get("account", {}).get("account_type", "free"),
                "license": data.get("account", {}).get("license", ""),
                "token": data.get("token", ""),
                "client_id": config.get("client_id", ""),
                "mode": mode_name,
            }
            return True, result, None

        if status_code == 429:
            wait = 30
            print(f"    ⚠ Rate limited (429). Ожидание {wait} сек...")
            time.sleep(wait)
            continue

        if status_code == 400:
            return False, None, f"HTTP 400: {text[:200]}"

        if status_code == 403:
            return False, None, f"HTTP 403: Access denied"

        # Другие ошибки — повтор
        if attempt < max_retries - 1:
            time.sleep(10)
        else:
            return False, None, f"HTTP {status_code}: {text[:200]}"

    return False, None, "Превышено количество попыток"


# ─── Генерация .conf файлов ───────────────────────────────────────────

# Глобальные overrides endpoint/порта (из CLI)
ENDPOINT_OVERRIDE = None
PORT_OVERRIDE = None


def get_endpoint(result):
    """Получить endpoint с правильным портом (4500 вместо 2408)."""
    if ENDPOINT_OVERRIDE:
        host = ENDPOINT_OVERRIDE
    else:
        host = result.get('endpoint', 'engage.cloudflareclient.com:4500')
        if ':2408' in host:
            host = host.replace(':2408', ':4500')
        if host.endswith(':0'):
            host = 'engage.cloudflareclient.com:4500'
    # Замена порта
    if PORT_OVERRIDE:
        if ':' in host:
            host = host.rsplit(':', 1)[0] + ':' + PORT_OVERRIDE
        else:
            host = host + ':' + PORT_OVERRIDE
    return host


def generate_wireguard_conf(result):
    endpoint = get_endpoint(result)
    return f"""[Interface]
PrivateKey = {result['private_key']}
Address = {result['ipv4_address']}, {result['ipv6_address']}
DNS = 1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001
MTU = 1280

[Peer]
PublicKey = {result['server_public_key']}
AllowedIPs = 0.0.0.0/0
Endpoint = {endpoint}
PersistentKeepalive = 25
"""


def generate_amneziawg_conf(result):
    endpoint = get_endpoint(result)
    return f"""[Interface]
PrivateKey = {result['private_key']}
Address = {result['ipv4_address']}, {result['ipv6_address']}
DNS = 1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001
MTU = 1280
Jc = 17
Jmin = 493
Jmax = 939
S1 = 0
S2 = 0
S3 = 0
S4 = 0
H1 = 1
H2 = 2
H3 = 3
H4 = 4
I1 = <b 0xc84d010000010000000000000363646e086a7364656c697672036e657400001c000100002904d0000000000000>

[Peer]
PublicKey = {result['server_public_key']}
AllowedIPs = 0.0.0.0/0
Endpoint = {endpoint}
PersistentKeepalive = 25
"""


# ─── Основной цикл ───────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Массовая генерация конфигураций WARP / AmneziaWG",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Примеры:
  python batch_register.py 15                       # 15 AmneziaWG конфигов
  python batch_register.py 10 --mode vauth            # 10 конфигов (режим vauth)
  python batch_register.py 20 --delay 20              # 20 конфигов, пауза 20 сек
  python batch_register.py 5 --format wireguard        # 5 WireGuard конфигов
  python batch_register.py 10 --prefix myvpn          # имена: myvpn-01.conf ...
  python batch_register.py 15 --zip results.zip       # упаковать в ZIP
  python batch_register.py 30 --delay 15 --zip all.zip # 30 конфигов в ZIP
""",
    )
    parser.add_argument("count", type=int, help="Количество конфигов для генерации")
    parser.add_argument("--mode", default="wgcf", choices=["wgcf", "vauth"],
                        help="Режим регистрации (по умолчанию: wgcf)")
    parser.add_argument("--format", default="amneziawg", choices=["amneziawg", "wireguard"],
                        help="Формат конфигов (по умолчанию: amneziawg)")
    parser.add_argument("--model", default="PC", help="Значение model (по умолчанию: PC)")
    parser.add_argument("--locale", default="en_US", help="Локаль (по умолчанию: en_US)")
    parser.add_argument("--output", default="output", help="Каталог для сохранения")
    parser.add_argument("--prefix", default="warp", help="Префикс имён файлов (по умолчанию: warp)")
    parser.add_argument("--delay", type=int, default=5,
                        help="Задержка между регистрациями в секундах (по умолчанию: 5)")
    parser.add_argument("--zip", default="", help="Упаковать результаты в ZIP-архив")
    parser.add_argument("--save-json", action="store_true",
                        help="Сохранить JSON-файлы аккаунтов (в дополнение к .conf)")
    parser.add_argument("--retry-on-error", action="store_true",
                        help="Повторять регистрацию при ошибке (до успеха)")
    parser.add_argument("--endpoint", default="",
                        help="Переопределить endpoint (например 162.159.192.1:4500)")
    parser.add_argument("--port", default="",
                        help="Переопределить порт (например 4500, 2408, 500, 880, 8854)")
    args = parser.parse_args()

    # Применяем overrides endpoint/порта
    global ENDPOINT_OVERRIDE, PORT_OVERRIDE
    ENDPOINT_OVERRIDE = args.endpoint or None
    PORT_OVERRIDE = args.port or None

    if args.count < 1:
        print("✗ Количество должно быть ≥ 1")
        sys.exit(1)

    if args.count > 100:
        print(f"⚠ Внимание: {args.count} конфигов займёт ~{args.count * (args.delay + 5) // 60} минут")
        confirm = input("Продолжить? (y/n): ")
        if confirm.lower() != 'y':
            print("Отменено.")
            sys.exit(0)

    os.makedirs(args.output, exist_ok=True)

    print(f"\n{'='*70}")
    print(f"  Массовая генерация конфигураций")
    print(f"{'='*70}")
    print(f"  Количество:     {args.count}")
    print(f"  Режим:          {args.mode}")
    print(f"  Формат:         {args.format}")
    print(f"  Задержка:       {args.delay} сек между регистрациями")
    print(f"  Каталог:        {args.output}/")
    print(f"  Префикс:        {args.prefix}")
    if args.zip:
        print(f"  ZIP-архив:      {args.zip}")
    print(f"{'='*70}\n")

    success_count = 0
    error_count = 0
    results = []
    saved_files = []
    start_time = time.time()

    for i in range(args.count):
        num = i + 1
        print(f"\n[{num}/{args.count}] Регистрация...")

        ok, result, error = register_one(args.mode, args.model, args.locale)

        if ok:
            success_count += 1
            results.append(result)

            # Генерация .conf
            if args.format == "wireguard":
                conf_content = generate_wireguard_conf(result)
            else:
                conf_content = generate_amneziawg_conf(result)

            # Имя файла
            suffix = "wg" if args.format == "wireguard" else "awg"
            conf_filename = f"{args.prefix}-{num:02d}-{suffix}.conf"
            conf_path = os.path.join(args.output, conf_filename)
            with open(conf_path, "w") as f:
                f.write(conf_content)
            saved_files.append(conf_path)

            print(f"  ✓ {conf_filename}")
            print(f"    ID:       {result['id']}")
            print(f"    Endpoint: {result['endpoint']}")
            print(f"    IPv4:     {result['ipv4_address']}")

            # Сохранение JSON (опционально)
            if args.save_json:
                json_filename = f"{args.prefix}-{num:02d}.json"
                json_path = os.path.join(args.output, json_filename)
                with open(json_path, "w") as f:
                    json.dump(result, f, indent=2)
                saved_files.append(json_path)

        else:
            error_count += 1
            print(f"  ✗ Ошибка: {error}")

            if args.retry_on_error and error_count < args.count:
                print(f"    Повтор...")
                time.sleep(30)
                # Повторная попытка
                ok2, result2, error2 = register_one(args.mode, args.model, args.locale)
                if ok2:
                    success_count += 1
                    error_count -= 1
                    results.append(result2)
                    if args.format == "wireguard":
                        conf_content = generate_wireguard_conf(result2)
                    else:
                        conf_content = generate_amneziawg_conf(result2)
                    suffix = "wg" if args.format == "wireguard" else "awg"
                    conf_filename = f"{args.prefix}-{num:02d}-{suffix}.conf"
                    conf_path = os.path.join(args.output, conf_filename)
                    with open(conf_path, "w") as f:
                        f.write(conf_content)
                    saved_files.append(conf_path)
                    print(f"  ✓ {conf_filename} (после повтора)")
                else:
                    print(f"  ✗ Повторная ошибка: {error2}")

        # Задержка перед следующей регистрацией
        if i < args.count - 1:
            print(f"  Ожидание {args.delay} сек...")
            time.sleep(args.delay)

    # Итоговая статистика
    elapsed = time.time() - start_time
    minutes = int(elapsed // 60)
    seconds = int(elapsed % 60)

    print(f"\n{'='*70}")
    print(f"  ИТОГИ")
    print(f"{'='*70}")
    print(f"  Успешно:    {success_count}/{args.count}")
    print(f"  Ошибок:     {error_count}")
    print(f"  Время:      {minutes} мин {seconds} сек")
    print(f"  Каталог:    {args.output}/")
    print(f"  Файлов:     {len(saved_files)}")
    print(f"{'='*70}")

    # Список файлов
    if saved_files:
        print(f"\n  Созданные файлы:")
        for f in saved_files:
            print(f"    {os.path.basename(f)}")

    # Упаковка в ZIP
    if args.zip and saved_files:
        zip_path = os.path.join(args.output, args.zip) if not os.path.isabs(args.zip) else args.zip
        with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as zf:
            for f in saved_files:
                zf.write(f, os.path.basename(f))
        print(f"\n  ✓ ZIP-архив: {zip_path}")

        # Также сохраняем общий JSON со всеми аккаунтами
        all_json_path = os.path.join(args.output, f"{args.prefix}-all-accounts.json")
        with open(all_json_path, "w") as f:
            json.dump(results, f, indent=2)
        print(f"  ✓ Общий JSON: {all_json_path}")

    print()


if __name__ == "__main__":
    main()
