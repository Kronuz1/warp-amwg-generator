"""
src/main.py — CLI-точка входа.

Обеспечивает командный интерфейс для:
- Регистрации нового устройства в WARP API.
- Импорта локальной конфигурации официального клиента.
- Генерации WireGuard-конфигурации.
- Генерации AmneziaWG-конфигурации.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Optional

import click

from .config_generator import ConfigGenerator
from .exceptions import WarpGeneratorError
from .logger import get_logger, setup_logging
from .models import WarpAccount
from .registration import WarpRegistrar
from .utils import load_json, load_toml_config

logger = get_logger(__name__)


# ---------------------------------------------------------------------------
# Загрузка настроек
# ---------------------------------------------------------------------------

def load_settings() -> dict:
    """Загрузить настройки из config/settings.toml.

    Возвращает:
        Словарь с настройками.
    """
    # Поиск TOML-файла относительно корня проекта.
    candidates = [
        Path.cwd() / "config" / "settings.toml",
        Path(__file__).resolve().parent.parent / "config" / "settings.toml",
    ]
    for candidate in candidates:
        if candidate.exists():
            return load_toml_config(candidate)
    return {}


# ---------------------------------------------------------------------------
# CLI-команды
# ---------------------------------------------------------------------------

@click.group()
@click.option("--verbose", "-v", is_flag=True, help="Включить отладочный лог.")
def cli(verbose: bool) -> None:
    """Генератор конфигураций Cloudflare WARP для WireGuard / AmneziaWG 2.0."""
    settings = load_settings()
    log_settings = settings.get("logging", {})
    level = "DEBUG" if verbose else log_settings.get("level", "INFO")
    setup_logging(
        level=level,
        log_format=log_settings.get("format", "%(asctime)s [%(levelname)s] %(name)s: %(message)s"),
        log_file=log_settings.get("log_file", ""),
    )


@cli.command()
@click.option(
    "--output", "-o",
    default="output",
    help="Каталог для сохранения данных аккаунта.",
)
@click.option(
    "--import-local", "-i",
    is_flag=False,
    flag_value="",
    default=None,
    help="Импортировать локальный конфиг официального клиента WARP. Укажите путь к config.json или оставьте пустым для автоопределения.",
)
@click.option(
    "--api-version",
    default="",
    help="Версия API клиента (например 0.230.0). Пусто = из settings.toml.",
)
@click.option(
    "--model",
    default="PC",
    help="Идентификатор платформы для регистрации (PC, Linux, Android, etc.).",
)
@click.option(
    "--locale",
    default="en_US",
    help="Локаль устройства.",
)
def register(output: str, import_local: Optional[str], model: str, locale: str, api_version: str) -> None:
    """Регистрация устройства в Cloudflare WARP и сохранение параметров.

    Два режима:
    1. API-регистрация (по умолчанию) — через api.cloudflareclient.com.
       Примечание: это неофициальный API, используется тем же endpoint,
       что и официальный клиент.
    2. Импорт локального конфига (--import-local) — строго официальный путь,
       импортирует config.json установленного клиента WARP.
    """
    try:
        settings = load_settings()
        api_settings = settings.get("api", {})
        net_settings = settings.get("network", {})

        if import_local is not None:
            # --- Режим импорта локального конфига ---
            config_path = import_local or _auto_detect_local_config()
            logger.info("Импорт локальной конфигурации из: %s", config_path)
            account = WarpRegistrar.import_local_config(config_path)
        else:
            # --- Режим API-регистрации ---
            logger.info("Регистрация нового устройства через WARP API")
            resolved_version = api_version or api_settings.get("api_version", "0.230.0")
            logger.info("Используется версия API: %s", resolved_version)
            registrar = WarpRegistrar(
                base_url=api_settings.get("base_url", "https://api.cloudflareclient.com"),
                client_version=resolved_version,
                max_retries=net_settings.get("max_retries", 3),
                retry_backoff_base=net_settings.get("retry_backoff_base", 1.5),
                retry_backoff_max=net_settings.get("retry_backoff_max", 30.0),
                connect_timeout=net_settings.get("connect_timeout", 10),
                read_timeout=net_settings.get("read_timeout", 30),
            )
            account = registrar.register_device(model=model, locale=locale)

        # Сохранение JSON-аккаунта.
        generator = ConfigGenerator(output_dir=output)
        json_path = generator.save_account_json(account)

        # Генерация конфигов.
        wg_path = generator.generate_wireguard_config(account)
        awg_path = generator.generate_amneziawg_config(account)

        click.echo(f"\n✓ Регистрация успешна!")
        click.echo(f"  Account ID: {account.account_id}")
        click.echo(f"  JSON:       {json_path}")
        click.echo(f"  WireGuard:  {wg_path}")
        click.echo(f"  AmneziaWG:  {awg_path}")

    except WarpGeneratorError as exc:
        logger.error("Ошибка: %s", exc)
        click.echo(f"✗ Ошибка: {exc}", err=True)
        sys.exit(1)
    except Exception as exc:
        logger.exception("Непредвиденная ошибка")
        click.echo(f"✗ Непредвиденная ошибка: {exc}", err=True)
        sys.exit(2)


@cli.command()
@click.option(
    "--config", "-c",
    required=True,
    type=click.Path(exists=True),
    help="Путь к JSON-файлу аккаунта WARP (warp_account.json).",
)
@click.option(
    "--format", "-f",
    "fmt",
    type=click.Choice(["wireguard", "amneziawg"]),
    default="wireguard",
    help="Формат выходного конфига.",
)
@click.option(
    "--output", "-o",
    default="output",
    help="Каталог для сохранения конфига.",
)
@click.option(
    "--target", "-t",
    type=click.Choice(["warp", "custom"]),
    default="warp",
    help="Целевой сервер: warp (Cloudflare WARP) или custom (собственный AmneziaWG).",
)
@click.option(
    "--jc", type=int, default=0, help="AmneziaWG: Junk packet count (только для target=custom)."
)
@click.option(
    "--jmin", type=int, default=0, help="AmneziaWG: Min junk packet size."
)
@click.option(
    "--jmax", type=int, default=0, help="AmneziaWG: Max junk packet size."
)
@click.option(
    "--s1", type=int, default=0, help="AmneziaWG: Transport header start byte."
)
@click.option(
    "--s2", type=int, default=0, help="AmneziaWG: Transport header end byte."
)
@click.option(
    "--h1", type=int, default=0, help="AmneziaWG: Transport header value 1."
)
@click.option(
    "--h2", type=int, default=0, help="AmneziaWG: Transport header value 2."
)
@click.option(
    "--h3", type=int, default=0, help="AmneziaWG: Transport header value 3."
)
@click.option(
    "--h4", type=int, default=0, help="AmneziaWG: Transport header value 4."
)
def generate(
    config: str,
    fmt: str,
    output: str,
    target: str,
    jc: int, jmin: int, jmax: int,
    s1: int, s2: int, h1: int, h2: int, h3: int, h4: int,
) -> None:
    """Генерация конфигурационного файла из сохранённого JSON-аккаунта.

    Позволяет повторно сгенерировать .conf-файл без новой регистрации.
    """
    try:
        # Загрузка аккаунта из JSON.
        data = load_json(config)
        account = WarpAccount(**data)

        # Настройки из TOML.
        settings = load_settings()
        wg_settings = settings.get("wireguard", {})

        generator = ConfigGenerator(
            output_dir=output,
            dns=wg_settings.get("dns", "1.1.1.1, 1.0.0.1"),
            mtu=wg_settings.get("mtu", 1280),
            allowed_ips=wg_settings.get("allowed_ips", "0.0.0.0/0, ::/0"),
            persistent_keepalive=wg_settings.get("persistent_keepalive", 0),
        )

        if fmt == "wireguard":
            path = generator.generate_wireguard_config(account)
        else:
            obfuscation = {
                "jc": jc, "jmin": jmin, "jmax": jmax,
                "s1": s1, "s2": s2,
                "h1": h1, "h2": h2, "h3": h3, "h4": h4,
            }
            path = generator.generate_amneziawg_config(
                account=account,
                obfuscation_params=obfuscation,
                target=target,
            )

        click.echo(f"\n✓ Конфигурация сгенерирована: {path}")

    except WarpGeneratorError as exc:
        logger.error("Ошибка: %s", exc)
        click.echo(f"✗ Ошибка: {exc}", err=True)
        sys.exit(1)
    except Exception as exc:
        logger.exception("Непредвиденная ошибка")
        click.echo(f"✗ Непредвиденная ошибка: {exc}", err=True)
        sys.exit(2)


@cli.command()
@click.option(
    "--config", "-c",
    required=True,
    type=click.Path(exists=True),
    help="Путь к JSON-файлу аккаунта WARP.",
)
def validate(config: str) -> None:
    """Валидация сохранённого JSON-аккаунта WARP.

    Проверяет наличие всех обязательных полей, корректность ключей,
    IP-адресов и endpoint.
    """
    try:
        from .validator import validate_warp_account

        data = load_json(config)
        validate_warp_account(data)
        click.echo("✓ Аккаунт валиден. Все поля корректны.")

    except WarpGeneratorError as exc:
        click.echo(f"✗ Ошибка валидации: {exc}", err=True)
        sys.exit(1)


# ---------------------------------------------------------------------------
# Автоопределение локального конфига
# ---------------------------------------------------------------------------

def _auto_detect_local_config() -> str:
    """Попытаться автоматически найти конфигурационный файл официального клиента WARP.

    Проверяет стандартные пути установки на Windows, Linux и macOS.
    На Windows клиент WARP может устанавливаться как пользовательское
    приложение или как системная служба — конфигурация хранится в разных местах.

    Возвращает:
        Путь к найденному файлу конфигурации.

    Raises:
        WarpGeneratorError: Если файл не найден.
    """
    import platform
    import os

    candidates = []

    if platform.system() == "Windows":
        # Пользовательская установка (per-user).
        local_appdata = os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))
        candidates.append(Path(local_appdata) / "Cloudflare" / "WARP" / "config.json")

        # Системная установка (ProgramData) — используется службой WARP.
        candidates.append(Path("C:/ProgramData/Cloudflare/WARP/config.json"))

        # Системный профиль службы (служба WARP работает как SYSTEM).
        system_profile = Path("C:/Windows/System32/config/systemprofile/AppData/Local/Cloudflare/WARP/config.json")
        candidates.append(system_profile)

        # Альтернативные пути установки.
        candidates.append(Path("C:/Program Files/Cloudflare/Cloudflare WARP/config.json"))
        candidates.append(Path("C:/Program Files (x86)/Cloudflare/Cloudflare WARP/config.json"))

        # Поиск в LocalAppData с подпапками (новые версии клиента).
        warp_local = Path(local_appdata) / "Cloudflare"
        if warp_local.exists():
            for item in warp_local.rglob("*.json"):
                if "warp" in str(item).lower() or "config" in item.name.lower():
                    candidates.append(item)

        # Поиск в ProgramData с подпапками.
        warp_programdata = Path("C:/ProgramData/Cloudflare")
        if warp_programdata.exists():
            for item in warp_programdata.rglob("*.json"):
                if "warp" in str(item).lower() or "config" in item.name.lower():
                    candidates.append(item)

    else:
        # Linux.
        candidates.append(Path("/var/lib/cloudflare-warp/warp/config.json"))
        candidates.append(Path("/var/lib/cloudflare-warp/config.json"))
        candidates.append(Path.home() / ".cloudflare-warp" / "config.json")

        # macOS.
        candidates.append(Path("/Library/Application Support/Cloudflare/warp/config.json"))
        candidates.append(Path.home() / "Library" / "Application Support" / "Cloudflare" / "warp" / "config.json")

    for candidate in candidates:
        if candidate.exists():
            logger.info("Автоопределён конфиг: %s", candidate)
            return str(candidate)

    raise WarpGeneratorError(
        "Не удалось автоматически найти config.json официального клиента WARP.\n"
        f"Проверенные пути:\n  " + "\n  ".join(str(c) for c in candidates) + "\n\n"
        "Возможные причины:\n"
        "  1. Официальный клиент WARP не установлен.\n"
        "     Скачайте с https://1.1.1.1/ и установите.\n"
        "  2. Клиент установлен, но не зарегистрирован.\n"
        "     Запустите клиент и выполните регистрацию.\n"
        "  3. Конфигурация хранится в нестандартном месте.\n"
        "     Найдите файл вручную и укажите путь:\n"
        "     python -m src.main register --import-local <полный_путь_к_config.json>\n\n"
        "Подсказка для Windows: выполните в командной строке:\n"
        '  dir /s /b %LOCALAPPDATA%\\Cloudflare\\*.json\n'
        '  dir /s /b C:\\ProgramData\\Cloudflare\\*.json'
    )


# ---------------------------------------------------------------------------
# Точка входа
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    cli()