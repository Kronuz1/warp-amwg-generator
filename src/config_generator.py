"""
src/config_generator.py — генерация конфигурационных файлов.

Формирует .conf-файлы для WireGuard и AmneziaWG 2.0 на основе
параметров, полученных при регистрации в Cloudflare WARP.

Поддерживаемые форматы:
- WireGuard (.conf) — стандартный формат, совместимый с WARP.
- AmneziaWG (.conf) — расширенный формат с параметрами обфускации
  (все параметры обфускации устанавливаются в 0 для совместимости с WARP).
"""

from __future__ import annotations

from pathlib import Path
from typing import Dict, Any, Optional

from .exceptions import ConfigurationError, CompatibilityError
from .logger import get_logger
from .models import WarpAccount, WireGuardConfig, AmneziaWGConfig
from .utils import secure_save_file
from .validator import validate_amneziawg_params

logger = get_logger(__name__)


class ConfigGenerator:
    """Генератор конфигурационных файлов WireGuard / AmneziaWG.

    Принимает WarpAccount и параметры формата, генерирует
    текст конфигурации и сохраняет в файл.
    """

    def __init__(
        self,
        output_dir: str | Path = "output",
        dns: str = "1.1.1.1, 1.0.0.1",
        mtu: int = 1280,
        allowed_ips: str = "0.0.0.0/0, ::/0",
        persistent_keepalive: int = 0,
    ) -> None:
        """Инициализировать генератор.

        Параметры:
            output_dir: Каталог для сохранения файлов.
            dns: DNS-серверы (через запятую).
            mtu: MTU интерфейса.
            allowed_ips: Разрешённые IP-адреса.
            persistent_keepalive: Интервал keepalive (0 = отключено).
        """
        self.output_dir = Path(output_dir)
        self.dns = dns
        self.mtu = mtu
        self.allowed_ips = allowed_ips
        self.persistent_keepalive = persistent_keepalive

    # -----------------------------------------------------------------------
    # WireGuard
    # -----------------------------------------------------------------------

    def generate_wireguard_config(
        self,
        account: WarpAccount,
        filename: str = "warp-wireguard.conf",
    ) -> Path:
        """Сгенерировать стандартный WireGuard .conf-файл для WARP.

        Формат файла:
            [Interface]
            PrivateKey = ...
            Address = 172.16.0.2/32, fd00::2/128
            DNS = 1.1.1.1, 1.0.0.1
            MTU = 1280

            [Peer]
            PublicKey = ...
            Endpoint = engage.cloudflareclient.com:2408
            AllowedIPs = 0.0.0.0/0, ::/0
            PersistentKeepalive = 0

        Параметры:
            account: Данные зарегистрированного аккаунта WARP.
            filename: Имя выходного файла.

        Возвращает:
            Путь к сохранённому файлу.
        """
        logger.info("Генерация WireGuard-конфигурации для %s", account.account_id)

        config = WireGuardConfig(
            private_key=account.private_key,
            ipv4_address=account.ipv4_address,
            ipv6_address=account.ipv6_address,
            dns=self.dns,
            mtu=self.mtu,
            server_public_key=account.server_public_key,
            endpoint=account.endpoint,
            allowed_ips=self.allowed_ips,
            persistent_keepalive=self.persistent_keepalive,
        )

        content = self._render_wireguard(config)
        path = self.output_dir / filename
        secure_save_file(content, path)

        logger.info("WireGuard-конфиг сохранён: %s", path)
        return path

    def _render_wireguard(self, config: WireGuardConfig) -> str:
        """Сформировать текст WireGuard .conf из модели.

        Параметры:
            config: Модель WireGuardConfig.

        Возвращает:
            Текст конфигурационного файла.
        """
        lines = [
            "[Interface]",
            f"PrivateKey = {config.private_key}",
            f"Address = {config.ipv4_address}, {config.ipv6_address}",
            f"DNS = {config.dns}",
            f"MTU = {config.mtu}",
            "",
            "[Peer]",
            f"PublicKey = {config.server_public_key}",
            f"Endpoint = {config.endpoint}",
            f"AllowedIPs = {config.allowed_ips}",
        ]

        if config.persistent_keepalive > 0:
            lines.append(f"PersistentKeepalive = {config.persistent_keepalive}")

        return "\n".join(lines) + "\n"

    # -----------------------------------------------------------------------
    # AmneziaWG 2.0
    # -----------------------------------------------------------------------

    def generate_amneziawg_config(
        self,
        account: WarpAccount,
        filename: str = "warp-amneziawg.conf",
        obfuscation_params: Optional[Dict[str, int]] = None,
        target: str = "warp",
    ) -> Path:
        """Сгенерировать AmneziaWG 2.0 .conf-файл для WARP.

        AmneziaWG расширяет формат WireGuard, добавляя секцию [Interface]
        с параметрами обфускации (Jc, Jmin, Jmax, S1, S2, H1, H2, H3, H4).

        ВАЖНО: При target="warp" все параметры обфускации ДОЛЖНЫ быть равны 0.
        Сервер WARP использует стандартный WireGuard и не поддерживает
        расширения AmneziaWG. Ненулевые параметры приведут к невозможности
        установки соединения.

        При target="custom" (собственный сервер AmneziaWG) можно использовать
        ненулевые параметры обфускации.

        Формат файла (target=warp, все обфускации = 0):
            [Interface]
            PrivateKey = ...
            Address = 172.16.0.2/32, fd00::2/128
            DNS = 1.1.1.1, 1.0.0.1
            MTU = 1280
            Jc = 0
            Jmin = 0
            Jmax = 0
            S1 = 0
            S2 = 0
            H1 = 0
            H2 = 0
            H3 = 0
            H4 = 0

            [Peer]
            PublicKey = ...
            Endpoint = engage.cloudflareclient.com:2408
            AllowedIPs = 0.0.0.0/0, ::/0

        Параметры:
            account: Данные зарегистрированного аккаунта WARP.
            filename: Имя выходного файла.
            obfuscation_params: Параметры обфускации AmneziaWG.
            target: "warp" или "custom".

        Возвращает:
            Путь к сохранённому файлу.
        """
        logger.info("Генерация AmneziaWG-конфигурации для %s (target=%s)", account.account_id, target)

        # Параметры обфускации по умолчанию — все нули (совместимость с WARP).
        default_params = {
            "jc": 0, "jmin": 0, "jmax": 0,
            "s1": 0, "s2": 0,
            "h1": 0, "h2": 0, "h3": 0, "h4": 0,
        }

        if obfuscation_params:
            default_params.update(obfuscation_params)

        # Валидация параметров обфускации (проверит совместимость с WARP).
        validate_amneziawg_params(default_params, target=target)

        config = AmneziaWGConfig(
            private_key=account.private_key,
            ipv4_address=account.ipv4_address,
            ipv6_address=account.ipv6_address,
            dns=self.dns,
            mtu=self.mtu,
            server_public_key=account.server_public_key,
            endpoint=account.endpoint,
            allowed_ips=self.allowed_ips,
            persistent_keepalive=self.persistent_keepalive,
            jc=default_params["jc"],
            jmin=default_params["jmin"],
            jmax=default_params["jmax"],
            s1=default_params["s1"],
            s2=default_params["s2"],
            h1=default_params["h1"],
            h2=default_params["h2"],
            h3=default_params["h3"],
            h4=default_params["h4"],
        )

        content = self._render_amneziawg(config)
        path = self.output_dir / filename
        secure_save_file(content, path)

        logger.info("AmneziaWG-конфиг сохранён: %s", path)
        return path

    def _render_amneziawg(self, config: AmneziaWGConfig) -> str:
        """Сформировать текст AmneziaWG .conf из модели.

        AmneziaWG использует тот же базовый формат, что и WireGuard,
        но добавляет параметры обфускации в секцию [Interface].

        Параметры:
            config: Модель AmneziaWGConfig.

        Возвращает:
            Текст конфигурационного файла.
        """
        lines = [
            "[Interface]",
            f"PrivateKey = {config.private_key}",
            f"Address = {config.ipv4_address}, {config.ipv6_address}",
            f"DNS = {config.dns}",
            f"MTU = {config.mtu}",
            # --- Параметры обфускации AmneziaWG 2.0 ---
            # При подключении к Cloudflare WARP все значения = 0.
            # Ненулевые значения работают только с собственным сервером AmneziaWG.
            f"Jc = {config.jc}",
            f"Jmin = {config.jmin}",
            f"Jmax = {config.jmax}",
            f"S1 = {config.s1}",
            f"S2 = {config.s2}",
            f"H1 = {config.h1}",
            f"H2 = {config.h2}",
            f"H3 = {config.h3}",
            f"H4 = {config.h4}",
            "",
            "[Peer]",
            f"PublicKey = {config.server_public_key}",
            f"Endpoint = {config.endpoint}",
            f"AllowedIPs = {config.allowed_ips}",
        ]

        if config.persistent_keepalive > 0:
            lines.append(f"PersistentKeepalive = {config.persistent_keepalive}")

        return "\n".join(lines) + "\n"

    # -----------------------------------------------------------------------
    # Сохранение JSON-аккаунта
    # -----------------------------------------------------------------------

    def save_account_json(
        self,
        account: WarpAccount,
        filename: str = "warp_account.json",
    ) -> Path:
        """Сохранить данные аккаунта WARP в JSON (для последующего использования).

        Параметры:
            account: Модель WarpAccount.
            filename: Имя файла.

        Возвращает:
            Путь к сохранённому файлу.
        """
        from .utils import save_json

        path = self.output_dir / filename
        data = account.model_dump(by_alias=True)
        save_json(data, path)
        logger.info("JSON аккаунта сохранён: %s", path)
        return path