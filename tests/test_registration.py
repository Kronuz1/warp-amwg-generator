"""
tests/test_registration.py — тесты модуля регистрации.

Проверяет:
- Парсинг ответа API регистрации.
- Импорт локального конфига.
- Обработку ошибок при невалидном ответе.

Использует mock-объекты для имитации HTTP-запросов.
"""

import base64
import json
import os
import sys
import tempfile
import pytest
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.exceptions import RegistrationError
from src.models import WarpAccount
from src.registration import WarpRegistrar
from src.utils import generate_keypair


class TestWarpRegistrar:
    """Тесты клиента регистрации WARP."""

    @pytest.fixture
    def keypair(self):
        return generate_keypair()

    @pytest.fixture
    def mock_api_response(self, keypair):
        """Имитация ответа API регистрации WARP."""
        return {
            "id": "test-account-uuid",
            "account": {
                "id": "test-account-uuid",
                "account_type": "free",
            },
            "config": {
                "interface": {
                    "addresses": {
                        "v4": "172.16.0.2/32",
                        "v6": "fd00::2/128",
                    },
                },
                "peers": [
                    {
                        "public_key": keypair["public_key"],
                        "endpoint": "engage.cloudflareclient.com:2408",
                    }
                ],
            },
        }

    def test_parse_registration_response(self, keypair, mock_api_response):
        """Парсинг валидного ответа API должен вернуть WarpAccount."""
        registrar = WarpRegistrar()
        account = registrar._parse_registration_response(
            response_data=mock_api_response,
            private_key=keypair["private_key"],
            public_key=keypair["public_key"],
        )

        assert isinstance(account, WarpAccount)
        assert account.account_id == "test-account-uuid"
        assert account.private_key == keypair["private_key"]
        assert account.client_public_key == keypair["public_key"]
        assert account.server_public_key == keypair["public_key"]
        assert account.ipv4_address == "172.16.0.2/32"
        assert account.ipv6_address == "fd00::2/128"
        assert account.endpoint == "engage.cloudflareclient.com:2408"

    def test_parse_response_missing_peers_raises(self, keypair):
        """Ответ без peers должен вызвать RegistrationError."""
        registrar = WarpRegistrar()
        with pytest.raises(RegistrationError):
            registrar._parse_registration_response(
                response_data={"config": {"peers": []}},
                private_key=keypair["private_key"],
                public_key=keypair["public_key"],
            )

    def test_parse_response_missing_addresses_raises(self, keypair):
        """Ответ без адресов должен вызвать RegistrationError."""
        registrar = WarpRegistrar()
        with pytest.raises(RegistrationError):
            registrar._parse_registration_response(
                response_data={
                    "config": {
                        "peers": [{"public_key": keypair["public_key"], "endpoint": "h:1"}],
                        "interface": {"addresses": {}},
                    }
                },
                private_key=keypair["private_key"],
                public_key=keypair["public_key"],
            )

    def test_register_device_with_mock(self, keypair, mock_api_response):
        """Полный цикл регистрации с mock-ответом API."""
        registrar = WarpRegistrar()

        # Мокаем _request_with_retry.
        with patch.object(
            registrar, "_request_with_retry", return_value=mock_api_response
        ):
            account = registrar.register_device(
                private_key=keypair["private_key"],
                public_key=keypair["public_key"],
            )

        assert isinstance(account, WarpAccount)
        assert account.account_id == "test-account-uuid"

    def test_register_device_api_error_raises(self, keypair):
        """Ошибка API должна вызвать RegistrationError."""
        registrar = WarpRegistrar()

        with patch.object(
            registrar,
            "_request_with_retry",
            side_effect=RegistrationError("HTTP 400: Bad Request", status_code=400),
        ):
            with pytest.raises(RegistrationError):
                registrar.register_device(
                    private_key=keypair["private_key"],
                    public_key=keypair["public_key"],
                )

    def test_import_local_config_valid(self, keypair, tmp_path):
        """Импорт валидного локального конфига должен вернуть WarpAccount."""
        config_data = {
            "device": {
                "id": "local-account-id",
                "config": {
                    "interface": {
                        "addresses": {
                            "v4": "172.16.0.2/32",
                            "v6": "fd00::2/128",
                        },
                    },
                    "peers": [
                        {
                            "public_key": keypair["public_key"],
                            "endpoint": "engage.cloudflareclient.com:2408",
                        }
                    ],
                },
            },
            "private_key": keypair["private_key"],
            "public_key": keypair["public_key"],
        }

        config_path = tmp_path / "config.json"
        config_path.write_text(json.dumps(config_data))

        account = WarpRegistrar.import_local_config(config_path)
        assert account.account_id == "local-account-id"
        assert account.private_key == keypair["private_key"]

    def test_import_local_config_not_found_raises(self, tmp_path):
        """Импорт несуществующего файла должен вызвать RegistrationError."""
        with pytest.raises(RegistrationError):
            WarpRegistrar.import_local_config(tmp_path / "nonexistent.json")

    def test_import_local_config_missing_peers_raises(self, keypair, tmp_path):
        """Импорт конфига без peers должен вызвать RegistrationError."""
        config_data = {
            "device": {
                "id": "test",
                "config": {
                    "interface": {"addresses": {"v4": "172.16.0.2/32", "v6": "fd00::2/128"}},
                    "peers": [],
                },
            },
            "private_key": keypair["private_key"],
            "public_key": keypair["public_key"],
        }

        config_path = tmp_path / "config.json"
        config_path.write_text(json.dumps(config_data))

        with pytest.raises(RegistrationError):
            WarpRegistrar.import_local_config(config_path)