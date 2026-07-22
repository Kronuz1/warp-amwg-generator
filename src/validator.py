"""
src/validator.py — валидация данных и параметров.

Проверка ключей, IP-адресов, параметров обфускации AmneziaWG,
а также контроль совместимости с Cloudflare WARP.
"""

from __future__ import annotations

import ipaddress
from typing import Dict, Any

from .exceptions import ValidationError, CompatibilityError
from .logger import get_logger
from .utils import validate_base64_key

logger = get_logger(__name__)


# ---------------------------------------------------------------------------
# Валидация IP-адресов
# ---------------------------------------------------------------------------

def validate_ip_address(address: str, version: int = 4) -> str:
    """Проверить корректность IP-адреса (IPv4 или IPv6).

    Параметры:
        address: Строка с IP-адресом (возможно с префиксом /N).
        version: 4 для IPv4, 6 для IPv6.

    Возвращает:
        Нормализованный адрес.

    Raises:
        ValidationError: Если адрес невалиден.
    """
    try:
        # ipaddress принимает как с префиксом, так и без.
        if "/" in address:
            network = ipaddress.ip_network(address, strict=False)
            if version == 4 and not isinstance(network, ipaddress.IPv4Network):
                raise ValueError(f"Ожидался IPv4, получен {type(network).__name__}")
            if version == 6 and not isinstance(network, ipaddress.IPv6Network):
                raise ValueError(f"Ожидался IPv6, получен {type(network).__name__}")
            return str(network)
        else:
            ip = ipaddress.ip_address(address)
            if version == 4 and not isinstance(ip, ipaddress.IPv4Address):
                raise ValueError(f"Ожидался IPv4, получен {type(ip).__name__}")
            if version == 6 and not isinstance(ip, ipaddress.IPv6Address):
                raise ValueError(f"Ожидался IPv6, получен {type(ip).__name__}")
            return str(ip)
    except ValueError as exc:
        raise ValidationError(f"Невалидный IPv{version} адрес '{address}': {exc}") from exc


def validate_endpoint(endpoint: str) -> str:
    """Проверить формат endpoint (host:port).

    Параметры:
        endpoint: Строка вида "host:port" или "ip:port".

    Возвращает:
        Исходную строку, если валидна.

    Raises:
        ValidationError: Если формат неверный.
    """
    if not endpoint or ":" not in endpoint:
        raise ValidationError(f"Невалидный endpoint: '{endpoint}' (ожидается host:port)")

    host, _, port_str = endpoint.rpartition(":")
    if not host or not port_str:
        raise ValidationError(f"Невалидный endpoint: '{endpoint}'")

    try:
        port = int(port_str)
        if not (1 <= port <= 65535):
            raise ValueError(f"Порт вне диапазона: {port}")
    except ValueError as exc:
        raise ValidationError(f"Невалидный порт в endpoint '{endpoint}': {exc}") from exc

    return endpoint


# ---------------------------------------------------------------------------
# Валидация параметров обфускации AmneziaWG
# ---------------------------------------------------------------------------

def validate_amneziawg_params(params: Dict[str, int], target: str = "warp") -> None:
    """Проверить параметры обфускации AmneziaWG на корректность и совместимость.

    Параметры:
        params: Словарь с ключами jc, jmin, jmax, s1, s2, h1, h2, h3, h4.
        target: Целевой сервер — "warp" (Cloudflare WARP) или "custom" (собственный AmneziaWG).

    Raises:
        ValidationError: Если значения вне диапазона.
        CompatibilityError: Если ненулевые параметры обфускации используются с WARP.
    """
    obfuscation_keys = ["jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"]

    # Проверка диапазонов.
    ranges = {
        "jc": (0, 255),
        "jmin": (0, 1280),
        "jmax": (0, 1280),
        "s1": (0, 255),
        "s2": (0, 255),
        "h1": (0, 255),
        "h2": (0, 255),
        "h3": (0, 255),
        "h4": (0, 255),
    }

    for key, (min_val, max_val) in ranges.items():
        val = params.get(key, 0)
        if not isinstance(val, int) or not (min_val <= val <= max_val):
            raise ValidationError(
                f"Параметр {key}={val} вне диапазона [{min_val}, {max_val}]"
            )

    # Проверка jmax >= jmin.
    if params.get("jmax", 0) < params.get("jmin", 0):
        raise ValidationError(
            f"jmax ({params.get('jmax')}) должен быть >= jmin ({params.get('jmin')})"
        )

    # Проверка совместимости с WARP.
    if target == "warp":
        nonzero = [k for k in obfuscation_keys if params.get(k, 0) != 0]
        if nonzero:
            raise CompatibilityError(
                "Ненулевые параметры обфускации AmneziaWG несовместимы с Cloudflare WARP. "
                f"Обнаружены ненулевые значения: {nonzero}. "
                "Сервер WARP использует стандартный WireGuard и не поддерживает "
                "расширения AmneziaWG. Установите все параметры обфускации в 0 "
                "для совместимости с WARP, либо используйте собственный сервер AmneziaWG.",
                nonzero_params=nonzero,
            )

    logger.debug("Параметры AmneziaWG валидны (target=%s)", target)


# ---------------------------------------------------------------------------
# Комплексная валидация аккаунта WARP
# ---------------------------------------------------------------------------

def validate_warp_account(account_data: Dict[str, Any]) -> None:
    """Проверить полноту и корректность данных зарегистрированного аккаунта.

    Параметры:
        account_data: Словарь с полями аккаунта WARP.

    Raises:
        ValidationError: Если обязательные поля отсутствуют или невалидны.
    """
    required_fields = [
        "id",
        "private_key",
        "client_public_key",
        "server_public_key",
        "ipv4_address",
        "ipv6_address",
    ]

    missing = [f for f in required_fields if not account_data.get(f)]
    if missing:
        raise ValidationError(
            f"Отсутствуют обязательные поля аккаунта: {missing}",
            missing=missing,
        )

    # Валидация ключей.
    for key_field in ["private_key", "client_public_key", "server_public_key"]:
        validate_base64_key(account_data[key_field])

    # Валидация IP-адресов.
    validate_ip_address(account_data["ipv4_address"], version=4)
    validate_ip_address(account_data["ipv6_address"], version=6)

    # Валидация endpoint, если присутствует.
    if account_data.get("endpoint"):
        validate_endpoint(account_data["endpoint"])

    logger.info("Аккаунт WARP валиден (id=%s)", account_data.get("id", "?"))