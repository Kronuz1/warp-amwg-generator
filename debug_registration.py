#!/usr/bin/env python3
"""
debug_registration.py — отладочный скрипт для тестирования регистрации WARP.

Скрипт пробует разные методы отправки запроса (requests, urllib),
разные версии API, разные заголовки — и выводит полный лог каждого
запроса и ответа для диагностики.

Использование:
    python debug_registration.py
    python debug_registration.py --try-all
    python debug_registration.py --api-version 0.250.0
    python debug_registration.py --method urllib
"""

import argparse
import base64
import json
import ssl
import sys
import os
import urllib.request
import urllib.error

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

try:
    from nacl.public import PrivateKey
    HAS_PYNACL = True
except ImportError:
    HAS_PYNACL = False


def generate_keypair():
    """Сгенерировать пару ключей X25519."""
    if not HAS_PYNACL:
        print("✗ PyNaCl не установлен. Установите: pip install pynacl")
        sys.exit(1)
    private = PrivateKey.generate()
    public = private.public_key
    private_b64 = base64.b64encode(bytes(private)).decode("ascii")
    public_b64 = base64.b64encode(bytes(public)).decode("ascii")
    return private_b64, public_b64


def build_body(public_key, model="PC", locale="en_US"):
    """Построить тело запроса регистрации."""
    return {
        "key": public_key,
        "install_id": "",
        "fcm_token": "",
        "tos": "",
        "model": model,
        "serial_number": "",
        "locale": locale,
    }


def build_url(base_url, api_version):
    """Построить URL endpoint регистрации."""
    parts = api_version.split(".")
    minor = parts[1] if len(parts) >= 2 else parts[0]
    return f"{base_url}/v0a{minor}/reg"


def try_with_requests(url, body, api_version, model, content_type="application/json"):
    """Отправить запрос через requests с json= параметром."""
    print(f"\n  [Метод 1: requests + json=]")
    headers = {
        "Content-Type": content_type,
        "CF-Client-Version": api_version,
        "User-Agent": "okhttp/3.12.1",
    }
    print(f"  Headers: {headers}")
    print(f"  Body: {json.dumps(body, separators=(',', ':'))[:200]}")
    try:
        resp = requests.post(url, json=body, headers=headers, timeout=(10, 30))
        print(f"  → HTTP {resp.status_code}")
        print(f"  → Body: {resp.text[:1000]}")
        return resp.status_code in (200, 201), resp.text
    except Exception as e:
        print(f"  → Ошибка: {e}")
        return False, str(e)


def try_with_requests_data(url, body, api_version, model, content_type="application/json"):
    """Отправить запрос через requests с data= параметром (явный JSON)."""
    print(f"\n  [Метод 2: requests + data=]")
    headers = {
        "Content-Type": content_type,
        "CF-Client-Version": api_version,
        "User-Agent": "okhttp/3.12.1",
        "Connection": "keep-alive",
    }
    body_str = json.dumps(body, separators=(',', ':'))
    print(f"  Headers: {headers}")
    print(f"  Body: {body_str[:200]}")
    try:
        resp = requests.post(url, data=body_str, headers=headers, timeout=(10, 30))
        print(f"  → HTTP {resp.status_code}")
        print(f"  → Body: {resp.text[:1000]}")
        return resp.status_code in (200, 201), resp.text
    except Exception as e:
        print(f"  → Ошибка: {e}")
        return False, str(e)


def try_with_urllib(url, body, api_version, model, content_type="application/json"):
    """Отправить запрос через urllib.request (максимальный контроль)."""
    print(f"\n  [Метод 3: urllib.request]")
    headers = {
        "Content-Type": content_type,
        "CF-Client-Version": api_version,
        "User-Agent": "okhttp/3.12.1",
        "Accept": "application/json",
    }
    body_bytes = json.dumps(body, separators=(',', ':')).encode("utf-8")
    print(f"  Headers: {headers}")
    print(f"  Body: {body_bytes[:200]}")
    try:
        req = urllib.request.Request(
            url,
            data=body_bytes,
            headers=headers,
            method="POST",
        )
        ctx = ssl.create_default_context()
        with urllib.request.urlopen(req, timeout=30, context=ctx) as resp:
            status = resp.status
            text = resp.read().decode("utf-8")
            print(f"  → HTTP {status}")
            print(f"  → Body: {text[:1000]}")
            return status in (200, 201), text
    except urllib.error.HTTPError as e:
        text = e.read().decode("utf-8", errors="replace")
        print(f"  → HTTP {e.code}")
        print(f"  → Body: {text[:1000]}")
        print(f"  → Headers: {dict(e.headers)}")
        return False, text
    except Exception as e:
        print(f"  → Ошибка: {e}")
        return False, str(e)


def try_with_requests_minimal(url, body, api_version, model):
    """Минимальный запрос — только обязательные заголовки."""
    print(f"\n  [Метод 4: requests минимальный]")
    headers = {
        "CF-Client-Version": api_version,
        "User-Agent": "okhttp/3.12.1",
    }
    print(f"  Headers: {headers}")
    print(f"  Body: {json.dumps(body, separators=(',', ':'))[:200]}")
    try:
        resp = requests.post(url, json=body, headers=headers, timeout=(10, 30))
        print(f"  → HTTP {resp.status_code}")
        print(f"  → Body: {resp.text[:1000]}")
        return resp.status_code in (200, 201), resp.text
    except Exception as e:
        print(f"  → Ошибка: {e}")
        return False, str(e)


def try_register(base_url, api_version, model, locale, method="all", delay_between=5):
    """Попытаться зарегистрировать устройство разными методами.

    Параметры:
        delay_between: Задержка (сек) между методами для предотвращения rate limit.
    """
    private_key, public_key = generate_keypair()
    url = build_url(base_url, api_version)
    body = build_body(public_key, model, locale)

    print(f"\n{'='*70}")
    print(f"Попытка регистрации")
    print(f"{'='*70}")
    print(f"  URL:          {url}")
    print(f"  API Version:  {api_version}")
    print(f"  Model:        {model}")
    print(f"  Locale:       {locale}")
    print(f"  Public key:   {public_key} ({len(public_key)} chars)")
    print(f"  Private key:  {private_key}")

    results = []
    methods_to_try = []

    if method in ("all", "requests"):
        methods_to_try.append(("requests+json", lambda: try_with_requests(url, body, api_version, model)))
    if method in ("all", "requests_data"):
        methods_to_try.append(("requests+data", lambda: try_with_requests_data(url, body, api_version, model)))
    if method in ("all", "urllib"):
        methods_to_try.append(("urllib", lambda: try_with_urllib(url, body, api_version, model)))
    if method in ("all", "minimal"):
        methods_to_try.append(("minimal", lambda: try_with_requests_minimal(url, body, api_version, model)))
    if method == "all":
        methods_to_try.append(("requests+json+charset", lambda: try_with_requests(url, body, api_version, model, "application/json; charset=utf-8")))

    for i, (name, func) in enumerate(methods_to_try):
        if i > 0:
            print(f"\n  Ожидание {delay_between} сек перед следующим методом...")
            import time
            time.sleep(delay_between)

        ok, text = func()
        results.append((name, ok, text, private_key, public_key))
        if ok:
            return True, private_key, public_key, text

        # Если получили 429 — ждём дольше.
        if "429" in text or "rate" in text.lower()[:100]:
            wait = 60
            print(f"\n  ⚠ Rate limited! Ожидание {wait} сек...")
            import time
            time.sleep(wait)

    # Итоги.
    print(f"\n{'='*70}")
    print(f"Итоги попыток:")
    for name, ok, text, _, _ in results:
        status = "✓ УСПЕХ" if ok else "✗ Ошибка"
        print(f"  {name}: {status}")
    print(f"{'='*70}")

    return False, private_key, public_key, None


def main():
    parser = argparse.ArgumentParser(description="Отладка регистрации WARP")
    parser.add_argument("--base-url", default="https://api.cloudflareclient.com")
    parser.add_argument("--api-version", default="0.230.0", help="Версия API")
    parser.add_argument("--model", default="PC", help="Значение model")
    parser.add_argument("--locale", default="en_US", help="Значение locale")
    parser.add_argument("--method", default="all",
                        choices=["all", "requests", "requests_data", "urllib", "minimal"],
                        help="Метод отправки запроса")
    parser.add_argument("--try-all-versions", action="store_true",
                        help="Перебрать несколько версий API")
    parser.add_argument("--try-all-models", action="store_true",
                        help="Перебрать несколько значений model")
    args = parser.parse_args()

    if args.try_all_versions:
        # ВАЖНО: между версиями ждём 10 сек для предотвращения rate limit.
        # Cloudflare rate-limit: 30 сек блокировки после слишком частых запросов.
        import time
        versions = ["0.230.0", "0.240.0", "0.250.0", "0.260.0", "0.200.0", "0.180.0",
                     "0.160.0", "0.150.0", "0.140.0", "0.120.0"]
        for i, v in enumerate(versions):
            if i > 0:
                print(f"\nОжидание 10 сек перед следующей версией...")
                time.sleep(10)
            ok, priv, pub, text = try_register(args.base_url, v, args.model, args.locale, args.method)
            if ok:
                print(f"\n✓✓✓ УСПЕШНАЯ ВЕРСИЯ: {v}")
                save_result(priv, pub, text)
                return
            print()
        print("\n✗ Ни одна версия не сработала.")
    elif args.try_all_models:
        models = ["PC", "Linux", "Android", "Windows", "macOS", "iOS", ""]
        for m in models:
            ok, priv, pub, text = try_register(args.base_url, args.api_version, m, args.locale, args.method)
            if ok:
                print(f"\n✓✓✓ УСПЕШНАЯ MODEL: {m}")
                save_result(priv, pub, text)
                return
            print()
        print("\n✗ Ни одна model не сработала.")
    else:
        ok, priv, pub, text = try_register(args.base_url, args.api_version, args.model, args.locale, args.method)
        if ok:
            save_result(priv, pub, text)
        else:
            print("\n✗ Регистрация не удалась. Попробуйте:")
            print("  python debug_registration.py --try-all-versions")
            print("  python debug_registration.py --try-all-models")
            print("  python debug_registration.py --method urllib")
            print("  python debug_registration.py --method minimal")


def save_result(private_key, public_key, response_text):
    """Сохранить результат успешной регистрации."""
    try:
        data = json.loads(response_text)
        config = data.get("config", {})
        peers = config.get("peers", [])
        addresses = config.get("interface", {}).get("addresses", {})
        result = {
            "id": data.get("id", ""),
            "private_key": private_key,
            "client_public_key": public_key,
            "server_public_key": peers[0].get("public_key", "") if peers else "",
            "ipv4_address": addresses.get("v4", ""),
            "ipv6_address": addresses.get("v6", ""),
            "endpoint": peers[0].get("endpoint", "") if peers else "",
            "account_type": data.get("account", {}).get("account_type", "free"),
        }
        with open("debug_registration_result.json", "w") as f:
            json.dump(result, f, indent=2)
        print(f"\n✓ Результат сохранён: debug_registration_result.json")
        print(f"  Account ID:  {result['id']}")
        print(f"  Server key: {result['server_public_key']}")
        print(f"  Endpoint:   {result['endpoint']}")
        print(f"  IPv4:       {result['ipv4_address']}")
        print(f"  IPv6:       {result['ipv6_address']}")
    except Exception as e:
        print(f"  Ошибка сохранения: {e}")


if __name__ == "__main__":
    main()
