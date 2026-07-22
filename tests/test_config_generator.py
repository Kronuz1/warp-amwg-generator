"""
tests/test_config_generator.py — тесты генератора конфигураций.

Проверяет:
- Корректность рендеринга WireGuard .conf.
- Корректность рендеринга AmneziaWG .conf.
- Наличие всех обязательных полей в выходных файлах.
- Поведение при ненулевых параметрах обфускации с target=warp.
"""

import os
import sys
import tempfile
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.config_generator import ConfigGenerator
from src.exceptions import CompatibilityError
from src.models import WarpAccount
from src.utils import generate_keypair


class TestConfigGenerator:
    """Тесты генератора конфигурационных файлов."""

    @pytest.fixture
    def account(self):
        """Фикстура: тестовый аккаунт WARP."""
        keypair = generate_keypair()
        return WarpAccount(
            id="test-account-123",
            private_key=keypair["private_key"],
            client_public_key=keypair["public_key"],
            server_public_key=keypair["public_key"],
            ipv4_address="172.16.0.2/32",
            ipv6_address="fd00::2/128",
            endpoint="engage.cloudflareclient.com:2408",
        )

    @pytest.fixture
    def generator(self, tmp_path):
        """Фикстура: генератор с временным каталогом."""
        return ConfigGenerator(output_dir=tmp_path)

    def test_wireguard_config_generation(self, generator, account):
        """WireGuard .conf должен содержать все обязательные поля."""
        path = generator.generate_wireguard_config(account, filename="test.conf")
        assert path.exists()

        content = path.read_text()
        assert "[Interface]" in content
        assert "[Peer]" in content
        assert account.private_key in content
        assert account.server_public_key in content
        assert account.endpoint in content
        assert "0.0.0.0/0" in content
        assert "1.1.1.1" in content

    def test_amneziawg_config_generation_warp(self, generator, account):
        """AmneziaWG .conf с target=warp должен иметь все обфускации = 0."""
        path = generator.generate_amneziawg_config(
            account, filename="test-awg.conf", target="warp"
        )
        assert path.exists()

        content = path.read_text()
        assert "[Interface]" in content
        assert "[Peer]" in content
        assert "Jc = 0" in content
        assert "Jmin = 0" in content
        assert "Jmax = 0" in content
        assert "S1 = 0" in content
        assert "S2 = 0" in content
        assert "H1 = 0" in content
        assert "H2 = 0" in content
        assert "H3 = 0" in content
        assert "H4 = 0" in content

    def test_amneziawg_nonzero_warp_raises(self, generator, account):
        """Ненулевые параметры обфускации с target=warp должны вызвать CompatibilityError."""
        with pytest.raises(CompatibilityError):
            generator.generate_amneziawg_config(
                account,
                filename="test-awg.conf",
                obfuscation_params={"jc": 3, "jmin": 50, "jmax": 100,
                                    "s1": 0, "s2": 0,
                                    "h1": 1, "h2": 2, "h3": 3, "h4": 4},
                target="warp",
            )

    def test_amneziawg_nonzero_custom_ok(self, generator, account):
        """Ненулевые параметры с target=custom должны сгенерировать конфиг."""
        path = generator.generate_amneziawg_config(
            account,
            filename="test-awg-custom.conf",
            obfuscation_params={"jc": 3, "jmin": 50, "jmax": 100,
                                "s1": 0, "s2": 0,
                                "h1": 1, "h2": 2, "h3": 3, "h4": 4},
            target="custom",
        )
        assert path.exists()

        content = path.read_text()
        assert "Jc = 3" in content
        assert "Jmin = 50" in content
        assert "Jmax = 100" in content

    def test_account_json_saved(self, generator, account):
        """JSON-аккаунт должен сохраняться и быть читаемым."""
        import json

        path = generator.save_account_json(account, filename="test.json")
        assert path.exists()

        data = json.loads(path.read_text())
        assert data["id"] == "test-account-123"
        assert data["private_key"] == account.private_key