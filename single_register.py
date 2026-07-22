#!/usr/bin/env python3
"""
single_register.py — регистрация устройства в Cloudflare WARP API.

Основано на исходном коде:
  - wgcf (ViRb3/wgcf, 8.4K stars) — ApiVersion="v0a1922", CF-Client-Version="a-6.3-1922"
  - Vauth/warp — CF-Client-Version="a-6.10-2158", URL="/v0a2158/reg"
  - badafans/warp-reg — полный формат запроса с непустыми полями

Ключевые отличия от старой версии:
  1. CF-Client-Version: формат "a-6.X-XXXX", НЕ "0.230.0"
  2. URL: /v0a{build}/reg, где build — 4 цифры из версии (1922, 2158)
  3. tos: ISO timestamp (обязательно!), НЕ пустая строка
  4. type: "Android" (поле, которого раньше не было!)
  5. install_id: 22-символьная случайная строка (Vauth), или пустая (wgcf)
  6. fcm_token: {install_id}:APA91b{134 chars} (Vauth), или пустая (wgcf)
  7. serial_number: = install_id (Vauth)

Использование:
  python single_register.py                    # wgcf-режим (v0a1922)
  python single_register.py --mode vauth        # Vauth-режим (v0a2158)
  python single_register.py --mode wgcf          # wgcf-режим (v0a1922)
  python single_register.py --try-both           # оба режима по очереди
  python single_register.py --wait 60            # подождать 60 сек перед запросом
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


# ─── Конфигурация режимов ─────────────────────────────────────────────

MODES = {
    "wgcf": {
        "api_version": "v0a1922",
        "cf_client_version": "a-6.3-1922",
        "use_empty_install_id": True,
        "include_type": True,
        "tls_version": "1.2",
        "description": "wgcf (ViRb3/wgcf, 8.4K stars)",
    },
    "vauth": {
        "api_version": "v0a2158",
        "cf_client_version": "a-6.10-2158",
        "use_empty_install_id": False,
        "include_type": False,
        "tls_version": "1.3",
        "description": "Vauth/warp (bash-скрипт)",
    },
}


# ─── Утилиты ─────────────────────────────────────────────────────────

def generate_keypair():
    """Генерация пары ключей X25519 (WireGuard-совместимая)."""
    private = PrivateKey.generate()
    public = private.public_key
    return (
        base64.b64encode(bytes(private)).decode("ascii"),
        base64.b64encode(bytes(public)).decode("ascii"),
    )


def random_string(length):
    """Случайная alphanumeric строка."""
    chars = string.ascii_letters + string.digits
    return "".join(random.choice(chars) for _ in range(length))


def get_timestamp():
    """ISO timestamp в формате WARP API: 2026-07-22T22:50:00.000Z"""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def build_install_id():
    """22-символьная случайная строка (как в Vauth/warp)."""
    return random_string(22)


def build_fcm_token(install_id):
    """FCM-токен в формате {install_id}:APA91b{134 chars} (как в Vauth/warp)."""
    return f"{install_id}:APA91b{random_string(134)}"


# ─── Регистрация ──────────────────────────────────────────────────────

def register(mode_name, model="PC", locale="en_US", output_dir="output"):
    """Регистрация устройства в WARP API.

    Параметры:
        mode_name: Ключ из MODES ("wgcf" или "vauth")
        model: Значение model ("PC", "Android", и т.д.)
        locale: Локаль ("en_US", "zh_CN", и т.д.)
        output_dir: Каталог для сохранения результатов
    """
    mode = MODES[mode_name]
    api_version = mode["api_version"]
    cf_version = mode["cf_client_version"]

    # Генерация ключей
    private_key, public_key = generate_keypair()

    # Поля запроса
    tos = get_timestamp()

    if mode["use_empty_install_id"]:
        # Режим wgcf: пустые install_id и fcm_token
        install_id = ""
        fcm_token = ""
        serial_number = ""
    else:
        # Режим Vauth: непустые install_id, fcm_token, serial_number
        install_id = build_install_id()
        fcm_token = build_fcm_token(install_id)
        serial_number = install_id

    # Тело запроса
    body = {
        "key": public_key,
        "install_id": install_id,
        "fcm_token": fcm_token,
        "tos": tos,
        "model": model,
        "serial_number": serial_number,
        "locale": locale,
    }

    # Режим wgcf добавляет поле type
    if mode["include_type"]:
        body["type"] = "Android"

    # URL
    url = f"https://api.cloudflareclient.com/{api_version}/reg"

    # Заголовки (точно как в wgcf и Vauth)
    headers = {
        "User-Agent": "okhttp/3.12.1",
        "CF-Client-Version": cf_version,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }

    # Логирование
    print(f"\n{'='*70}")
    print(f"Режим: {mode_name} ({mode['description']})")
    print(f"{'='*70}")
    print(f"  URL:               {url}")
    print(f"  CF-Client-Version: {cf_version}")
    print(f"  Model:             {model}")
    print(f"  Locale:            {locale}")
    print(f"  TLS:               {mode['tls_version']}")
    print(f"  Public key:         {public_key}")
    print(f"  Private key:        {private_key}")
    print(f"  TOS:               {tos}")
    print(f"  Install ID:        {install_id or '(empty)'}")
    print(f"  FCM token:         {fcm_token[:30] + '...' if fcm_token else '(empty)'}")
    print(f"  Serial number:     {serial_number or '(empty)'}")
    if mode["include_type"]:
        print(f"  Type:              Android")
    print(f"  Body:              {json.dumps(body, separators=(',', ':'))}")
    print(f"  Headers:           {headers}")

    # Отправка запроса
    print(f"\n  Отправка запроса...")

    body_json = json.dumps(body, separators=(',', ':'))
    body_bytes = body_json.encode("utf-8")

    # Настройка TLS
    if mode["tls_version"] == "1.2":
        # wgcf: TLS 1.2 only, no HTTP/2
        ssl_context = ssl.create_default_context()
        ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2
        ssl_context.maximum_version = ssl.TLSVersion.TLSv1_2
    else:
        # Vauth: TLS 1.3
        ssl_context = ssl.create_default_context()
        ssl_context.minimum_version = ssl.TLSVersion.TLSv1_3
        ssl_context.maximum_version = ssl.TLSVersion.TLSv1_3

    # Метод 1: requests с кастомным TLS
    if HAS_REQUESTS:
        try:
            from requests.adapters import HTTPAdapter
            from urllib3.util.ssl_ import create_urllib3_context

            session = requests.Session()

            # Принудительный TLS через adapter
            class TLSAdapter(HTTPAdapter):
                def init_poolmanager(self, *args, **kwargs):
                    ctx = create_urllib3_context()
                    if mode["tls_version"] == "1.2":
                        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
                    else:
                        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
                        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
                    kwargs["ssl_context"] = ctx
                    return super().init_poolmanager(*args, **kwargs)

            session.mount("https://", TLSAdapter())

            resp = session.post(
                url,
                data=body_bytes,
                headers=headers,
                timeout=(10, 30),
            )
            return _handle_response(resp.status_code, resp.text, private_key, public_key, mode_name, output_dir)
        except Exception as e:
            print(f"  ✗ requests error: {e}")
            # Fallback на urllib

    # Метод 2: urllib (fallback)
    print(f"  Использование urllib...")
    try:
        import urllib.request
        import urllib.error

        req = urllib.request.Request(
            url,
            data=body_bytes,
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=30, context=ssl_context) as resp:
            return _handle_response(resp.status, resp.read().decode("utf-8"), private_key, public_key, mode_name, output_dir)
    except urllib.error.HTTPError as e:
        text = e.read().decode("utf-8", errors="replace")
        return _handle_response(e.code, text, private_key, public_key, mode_name, output_dir)
    except Exception as e:
        print(f"  ✗ urllib error: {e}")
        return False, str(e), private_key, public_key


def _handle_response(status_code, text, private_key, public_key, mode_name, output_dir):
    """Обработка ответа API."""
    print(f"\n  → HTTP {status_code}")
    # Показать первые 500 символов ответа
    print(f"  → Body: {text[:500]}")

    if status_code == 429:
        print("\n  ⚠ RATE LIMITED (HTTP 429).")
        print("  Это НЕ ошибка формата — запрос правильный, но Cloudflare ограничивает частоту.")
        print("  Подождите 60 секунд и попробуйте снова.")
        return False, text, private_key, public_key

    if status_code == 400:
        print("\n  ✗ HTTP 400 — Invalid registration request.")
        print("  Проверьте лог выше и попробуйте другой режим (--mode vauth или --mode wgcf).")
        return False, text, private_key, public_key

    if status_code == 403:
        print("\n  ✗ HTTP 403 — Access denied.")
        print("  Cloudflare блокирует запрос (возможно, TLS fingerprint или IP).")
        print("  Попробуйте: python single_register.py --mode vauth")
        return False, text, private_key, public_key

    if status_code in (200, 201):
        print("\n  ✓ УСПЕХ! Регистрация прошла успешно!")
        save_result(private_key, public_key, text, output_dir, mode_name)
        return True, text, private_key, public_key

    print(f"\n  ✗ Неожиданный HTTP {status_code}")
    return False, text, private_key, public_key


# ─── Сохранение результата ─────────────────────────────────────────────

def save_result(private_key, public_key, response_text, output_dir, mode_name):
    """Сохранение результата регистрации в файлы."""
    try:
        data = json.loads(response_text)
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
            "endpoint_v4": endpoint_obj.get("v4", ""),
            "endpoint_v6": endpoint_obj.get("v6", ""),
            "account_type": data.get("account", {}).get("account_type", "free"),
            "license": data.get("account", {}).get("license", ""),
            "token": data.get("token", ""),
            "client_id": config.get("client_id", ""),
            "mode": mode_name,
            "warp_enabled": data.get("warp_enabled", False),
        }

        os.makedirs(output_dir, exist_ok=True)

        # JSON с полными данными аккаунта
        result_path = os.path.join(output_dir, "warp_account.json")
        with open(result_path, "w") as f:
            json.dump(result, f, indent=2)

        # Endpoint: используем engage.cloudflareclient.com:4500 (по умолчанию)
        # вместо :2408 из API-ответа (порт 2408 часто заблокирован)
        endpoint = result.get('endpoint', 'engage.cloudflareclient.com:4500')
        if ':2408' in endpoint:
            endpoint = endpoint.replace(':2408', ':4500')
        if endpoint.endswith(':0'):
            endpoint = 'engage.cloudflareclient.com:4500'

        # WireGuard конфиг (без обфускации — для клиентов без AmneziaWG)
        wg_conf = f"""[Interface]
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
        wg_path = os.path.join(output_dir, "warp-wireguard.conf")
        with open(wg_path, "w") as f:
            f.write(wg_conf)

        # AmneziaWG 2.0 конфиг (с обфускацией, совместимый с WARP)
        # Jc/Jmin/Jmax — ненулевые значения для обфускации (DPI не видит WireGuard)
        # I1 — CPS-сигнатура (DNS-запрос), маскирует начало соединения
        # S1-S4=0, H1-H4=1,2,3,4 — WARP-совместимые значения
        # AllowedIPs только IPv4 — WARP не маршрутизирует IPv6 через туннель
        awg_conf = f"""[Interface]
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
        awg_path = os.path.join(output_dir, "warp-amneziawg.conf")
        with open(awg_path, "w") as f:
            f.write(awg_conf)

        print(f"\n  ✓ Файлы сохранены в {output_dir}/:")
        print(f"    warp_account.json")
        print(f"    warp-wireguard.conf")
        print(f"    warp-amneziawg.conf")
        print(f"\n  Account ID:    {result['id']}")
        print(f"  Server key:    {result['server_public_key']}")
        print(f"  Endpoint:      {result['endpoint']}")
        print(f"  IPv4:          {result['ipv4_address']}")
        print(f"  IPv6:          {result['ipv6_address']}")
        print(f"  License:       {result['license']}")
        print(f"  Token:         {result['token']}")
        print(f"  Account type:  {result['account_type']}")
        print(f"  Mode:          {result['mode']}")
    except Exception as e:
        print(f"  Ошибка сохранения: {e}")
        # Сохранить сырой ответ для отладки
        os.makedirs(output_dir, exist_ok=True)
        with open(os.path.join(output_dir, "warp_raw_response.json"), "w") as f:
            f.write(response_text)
        print(f"  Сырой ответ сохранён в {output_dir}/warp_raw_response.json")


# ─── CLI ──────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Регистрация устройства в Cloudflare WARP API",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Примеры:
  python single_register.py                        # wgcf-режим (v0a1922)
  python single_register.py --mode vauth            # Vauth-режим (v0a2158)
  python single_register.py --try-both              # оба режима по очереди
  python single_register.py --wait 60              # подождать 60 сек
  python single_register.py --mode vauth --wait 60  # Vauth + ожидание

Режимы:
  wgcf   — URL: /v0a1922/reg, CF-Client-Version: a-6.3-1922
           Пустые install_id/fcm_token, поле type=Android, TLS 1.2
           (основано на ViRb3/wgcf, 8.4K stars)

  vauth  — URL: /v0a2158/reg, CF-Client-Version: a-6.10-2158
           Непустые install_id/fcm_token/serial_number, TLS 1.3
           (основано на Vauth/warp)
"""
    )
    parser.add_argument("--mode", default="wgcf", choices=["wgcf", "vauth"],
                        help="Режим регистрации (по умолчанию: wgcf)")
    parser.add_argument("--try-both", action="store_true",
                        help="Попробовать оба режима по очереди")
    parser.add_argument("--model", default="PC", help="Значение model (по умолчанию: PC)")
    parser.add_argument("--locale", default="en_US", help="Локаль (по умолчанию: en_US)")
    parser.add_argument("--output", default="output", help="Каталог для результатов")
    parser.add_argument("--wait", type=int, default=0,
                        help="Подождать N секунд перед запросом (снятие rate limit)")
    args = parser.parse_args()

    if args.wait > 0:
        print(f"Ожидание {args.wait} сек перед запросом (снятие rate limit)...")
        time.sleep(args.wait)

    if args.try_both:
        # Попробовать оба режима с задержкой между ними
        for i, mode_name in enumerate(["wgcf", "vauth"]):
            if i > 0:
                print(f"\n{'='*70}")
                print(f"Ожидание 15 сек перед следующим режимом...")
                print(f"{'='*70}")
                time.sleep(15)

            ok, text, priv, pub = register(mode_name, args.model, args.locale, args.output)
            if ok:
                print(f"\n✓✓✓ УСПЕШНАЯ РЕГИСТРАЦИЯ в режиме: {mode_name}")
                return
            elif text and "429" in str(text):
                print(f"\n⚠ Rate limited в режиме {mode_name}. Подождите 60 сек.")
                print(f"  Попробуйте: python single_register.py --mode {mode_name} --wait 60")
                return

        print(f"\n✗ Ни один режим не сработал.")
        print(f"\nВозможные причины:")
        print(f"  1. Rate limit — подождите 60 сек и попробуйте снова")
        print(f"  2. IP-блокировка — попробуйте через прокси/VPN")
        print(f"  3. API изменился — проверьте актуальную версию WARP клиента")
    else:
        ok, text, priv, pub = register(args.mode, args.model, args.locale, args.output)
        if ok:
            print(f"\n✓✓✓ УСПЕШНАЯ РЕГИСТРАЦИЯ в режиме: {args.mode}")
        elif text and "429" in str(text):
            print(f"\n⚠ Rate limited. Подождите 60 сек и попробуйте снова:")
            print(f"  python single_register.py --mode {args.mode} --wait 60")
        elif text and "400" in str(text):
            print(f"\n✗ HTTP 400. Попробуйте другой режим:")
            other = "vauth" if args.mode == "wgcf" else "wgcf"
            print(f"  python single_register.py --mode {other} --wait 60")
            print(f"  или: python single_register.py --try-both --wait 60")
        elif text and "403" in str(text):
            print(f"\n✗ HTTP 403. Cloudflare блокирует запрос.")
            print(f"  Попробуйте другой режим или используйте curl:")
            print(f"  curl -X POST 'https://api.cloudflareclient.com/v0a2158/reg' \\")
            print(f"    -H 'User-Agent: okhttp/3.12.1' \\")
            print(f"    -H 'CF-Client-Version: a-6.10-2158' \\")
            print(f"    -H 'Content-Type: application/json' \\")
            print(f"    --tlsv1.3 \\")
            print(f"    -d '{{...}}'")


if __name__ == "__main__":
    main()
