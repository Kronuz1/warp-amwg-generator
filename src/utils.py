"""
src/utils.py — вспомогательные функции.

Генерация ключей, кодирование/декодирование Base64, чтение TOML-конфигов,
работа с путями.
"""

from __future__ import annotations

import base64
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, Optional

from nacl.public import PrivateKey

from .exceptions import ValidationError
from .logger import get_logger

logger = get_logger(__name__)


# ---------------------------------------------------------------------------
# Генерация ключей X25519 (Curve25519)
# ---------------------------------------------------------------------------

def generate_keypair() -> Dict[str, str]:
    """Сгенерировать пару ключей X25519 для WireGuard/AmneziaWG.

    WireGuard использует Curve25519 для handshake. PyNaCl предоставляет
    совместимую реализацию через PrivateKey / PublicKey.

    Возвращает:
        Словарь с ключами:
          - 'private_key': Base64-кодированный приватный ключ (32 байта → 44 символа)
          - 'public_key':  Base64-кодированный публичный ключ (32 байта → 44 символа)
    """
    private = PrivateKey.generate()
    public = private.public_key

    private_b64 = base64.b64encode(bytes(private)).decode("ascii")
    public_b64 = base64.b64encode(bytes(public)).decode("ascii")

    logger.debug("Сгенерирована пара ключей X25519 (pub=%s...)", public_b64[:8])
    return {"private_key": private_b64, "public_key": public_b64}


# ---------------------------------------------------------------------------
# Валидация Base64-ключей
# ---------------------------------------------------------------------------

def validate_base64_key(key: str, expected_len: int = 44) -> str:
    """Проверить, что строка является валидным Base64-ключом заданной длины.

    WireGuard-ключи — это 32 байта, закодированные в Base64 → 44 символа
    (включая один символ '=' для выравнивания).

    Параметры:
        key: Строка для проверки.
        expected_len: Ожидаемая длина Base64-строки (по умолчанию 44).

    Возвращает:
        Исходную строку, если валидация прошла.

    Raises:
        ValidationError: Если ключ невалиден.
    """
    if not key or not isinstance(key, str):
        raise ValidationError("Ключ пуст или не является строкой", key=key)

    key = key.strip()

    if len(key) != expected_len:
        raise ValidationError(
            f"Неверная длина ключа: {len(key)}, ожидается {expected_len}",
            key=key[:8] + "...",
        )

    try:
        decoded = base64.b64decode(key, validate=True)
    except Exception as exc:
        raise ValidationError(f"Ошибка декодирования Base64: {exc}", key=key[:8] + "...") from exc

    if len(decoded) != 32:
        raise ValidationError(
            f"Декодированный ключ имеет длину {len(decoded)} байт, ожидается 32",
            key=key[:8] + "...",
        )

    return key


# ---------------------------------------------------------------------------
# Чтение/запись JSON
# ---------------------------------------------------------------------------

def save_json(data: Dict[str, Any], path: str | Path) -> Path:
    """Сохранить словарь в JSON-файл.

    Параметры:
        data: Данные для сохранения.
        path: Путь к файлу.

    Возвращает:
        Путь к сохранённому файлу.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    logger.debug("JSON сохранён: %s", path)
    return path


def load_json(path: str | Path) -> Dict[str, Any]:
    """Загрузить JSON-файл.

    Параметры:
        path: Путь к файлу.

    Возвращает:
        Словарь с данными.

    Raises:
        ValidationError: Если файл не существует или невалиден.
    """
    path = Path(path)
    if not path.exists():
        raise ValidationError(f"Файл не найден: {path}")
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"Ошибка парсинга JSON: {exc}", path=str(path)) from exc


# ---------------------------------------------------------------------------
# Чтение TOML-конфигурации
# ---------------------------------------------------------------------------

def load_toml_config(path: str | Path = "config/settings.toml") -> Dict[str, Any]:
    """Загрузить TOML-конфигурацию проекта.

    Использует tomllib (Python 3.11+) или tomli (старшие версии).

    Параметры:
        path: Путь к TOML-файлу. По умолчанию config/settings.toml.

    Возвращает:
        Словарь с настройками.
    """
    path = Path(path)
    if not path.exists():
        logger.warning("TOML-конфиг не найден: %s — используются значения по умолчанию", path)
        return {}

    # Python 3.11+ имеет tomllib в stdlib; для < 3.11 используем tomli.
    if sys.version_info >= (3, 11):
        import tomllib
        with open(path, "rb") as f:
            return tomllib.load(f)
    else:
        try:
            import tomli
            with open(path, "rb") as f:
                return tomli.load(f)
        except ImportError:
            logger.warning("tomli не установлен — возвращаем пустой конфиг")
            return {}


# ---------------------------------------------------------------------------
# Безопасное сохранение ключей
# ---------------------------------------------------------------------------

def secure_save_file(content: str, path: str | Path, mode: int = 0o600) -> Path:
    """Сохранить файл с ограниченными правами доступа.

    На Unix-системах устанавливает права 0600 (только владелец).
    На Windows права управляются через ACL; функция создаёт файл
    и рекомендует использовать BitLocker/шифрование папки.

    Параметры:
        content: Содержимое файла.
        path: Путь к файлу.
        mode: Unix-права (по умолчанию 0o600).

    Возвращает:
        Путь к сохранённому файлу.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with open(path, "w", encoding="utf-8") as f:
        f.write(content)

    # Установка прав на Unix.
    if os.name == "posix":
        os.chmod(path, mode)
        logger.debug("Файл сохранён с правами %o: %s", mode, path)
    else:
        logger.info("Windows: убедитесь, что файл защищён через NTFS ACL / BitLocker: %s", path)

    return path