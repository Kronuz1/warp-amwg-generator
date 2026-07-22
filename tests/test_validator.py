"""
tests/test_validator.py — тесты модуля валидации.

Проверяет:
- Валидацию Base64-ключей.
- Валидацию IP-адресов (IPv4/IPv6).
- Валидацию endpoint (host:port).
- Валидацию параметров обфускации AmneziaWG.
- Проверку совместимости с WARP (CompatibilityError при ненулевых параметрах).
"""

import base64
import os
import sys
import pytest

# Добавляем корень проекта в sys.path для импорта.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.exceptions import ValidationError, CompatibilityError
from src.utils import generate_keypair, validate_base64_key
from src.validator import (
    validate_ip_address,
    validate_endpoint,
    validate_amneziawg_params,
    validate_warp_account,
)


class TestBase64KeyValidation:
    """Тесты валидации Base64-ключей WireGuard."""

    def test_valid_key(self):
        """Валидный 32-байтовый ключ в Base64 должен пройти проверку."""
        keypair = generate_keypair()
        result = validate_base64_key(keypair["private_key"])
        assert result == keypair["private_key"]

    def test_empty_key_raises(self):
        """Пустой ключ должен вызвать ValidationError."""
        with pytest.raises(ValidationError):
            validate_base64_key("")

    def test_wrong_length_raises(self):
        """Ключ неверной длины должен вызвать ValidationError."""
        with pytest.raises(ValidationError):
            validate_base64_key("short")

    def test_invalid_base64_raises(self):
        """Невалидный Base64 должен вызвать ValidationError."""
        with pytest.raises(ValidationError):
            validate_base64_key("!!!not_valid_base64!!!not_valid_bas64!!")


class TestIPAddressValidation:
    """Тесты валидации IP-адресов."""

    def test_valid_ipv4(self):
        assert validate_ip_address("172.16.0.2", version=4) == "172.16.0.2"

    def test_valid_ipv4_with_prefix(self):
        assert validate_ip_address("172.16.0.2/32", version=4) == "172.16.0.2/32"

    def test_valid_ipv6(self):
        assert validate_ip_address("fd00::2", version=6) == "fd00::2"

    def test_valid_ipv6_with_prefix(self):
        assert validate_ip_address("fd00::2/128", version=6) == "fd00::2/128"

    def test_invalid_ipv4_raises(self):
        with pytest.raises(ValidationError):
            validate_ip_address("999.999.999.999", version=4)

    def test_wrong_version_raises(self):
        """IPv6-адрес с version=4 должен вызвать ошибку."""
        with pytest.raises(ValidationError):
            validate_ip_address("fd00::2", version=4)


class TestEndpointValidation:
    """Тесты валидации endpoint."""

    def test_valid_endpoint(self):
        assert validate_endpoint("engage.cloudflareclient.com:2408") == "engage.cloudflareclient.com:2408"

    def test_valid_ip_endpoint(self):
        assert validate_endpoint("162.159.192.1:2408") == "162.159.192.1:2408"

    def test_missing_port_raises(self):
        with pytest.raises(ValidationError):
            validate_endpoint("engage.cloudflareclient.com")

    def test_port_out_of_range_raises(self):
        with pytest.raises(ValidationError):
            validate_endpoint("engage.cloudflareclient.com:99999")

    def test_empty_endpoint_raises(self):
        with pytest.raises(ValidationError):
            validate_endpoint("")


class TestAmneziaWGParamsValidation:
    """Тесты валидации параметров обфускации AmneziaWG."""

    def test_all_zero_warp_ok(self):
        """Все нули с target=warp должны пройти без ошибок."""
        params = {k: 0 for k in ["jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"]}
        validate_amneziawg_params(params, target="warp")

    def test_nonzero_warp_raises_compatibility(self):
        """Ненулевые параметры с target=warp должны вызвать CompatibilityError."""
        params = {k: 0 for k in ["jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"]}
        params["jc"] = 3
        with pytest.raises(CompatibilityError):
            validate_amneziawg_params(params, target="warp")

    def test_nonzero_custom_ok(self):
        """Ненулевые параметры с target=custom должны пройти."""
        params = {k: 0 for k in ["jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"]}
        params["jc"] = 3
        params["jmin"] = 50
        params["jmax"] = 100
        params["s1"] = 0
        params["s2"] = 0
        params["h1"] = 1
        params["h2"] = 2
        params["h3"] = 3
        params["h4"] = 4
        validate_amneziawg_params(params, target="custom")

    def test_jmax_less_than_jmin_raises(self):
        params = {k: 0 for k in ["jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"]}
        params["jmin"] = 100
        params["jmax"] = 50
        with pytest.raises(ValidationError):
            validate_amneziawg_params(params, target="custom")

    def test_out_of_range_raises(self):
        params = {k: 0 for k in ["jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"]}
        params["jc"] = 999
        with pytest.raises(ValidationError):
            validate_amneziawg_params(params, target="custom")


class TestWarpAccountValidation:
    """Тесты валидации аккаунта WARP."""

    def _valid_account_data(self):
        keypair = generate_keypair()
        return {
            "id": "test-account-id",
            "private_key": keypair["private_key"],
            "client_public_key": keypair["public_key"],
            "server_public_key": keypair["public_key"],  # для теста используем тот же ключ
            "ipv4_address": "172.16.0.2/32",
            "ipv6_address": "fd00::2/128",
            "endpoint": "engage.cloudflareclient.com:2408",
        }

    def test_valid_account(self):
        data = self._valid_account_data()
        validate_warp_account(data)

    def test_missing_field_raises(self):
        data = self._valid_account_data()
        del data["private_key"]
        with pytest.raises(ValidationError):
            validate_warp_account(data)

    def test_invalid_key_raises(self):
        data = self._valid_account_data()
        data["server_public_key"] = "invalid"
        with pytest.raises(ValidationError):
            validate_warp_account(data)