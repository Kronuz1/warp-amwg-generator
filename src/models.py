"""
src/models.py — модели данных (Pydantic v2).

Содержит все структуры данных, используемые в проекте:
- WarpAccount — данные зарегистрированного устройства WARP.
- WireGuardConfig — параметры конфигурации WireGuard.
- AmneziaWGConfig — расширенная конфигурация AmneziaWG 2.0.
- RegistrationRequest — тело запроса при регистрации.
"""

from __future__ import annotations

from pydantic import BaseModel, Field, field_validator
from typing import Optional


class RegistrationRequest(BaseModel):
    """Тело POST-запроса при регистрации нового устройства в WARP API.

    Cloudflare WARP API ожидает ключ, сгенерированный клиентом (X25519),
    и базовую информацию об устройстве.
    """

    key: str = Field(..., description="Публичный ключ X25519 в Base64 (44 символа)")
    install_id: str = Field(default="", description="Уникальный ID установки (UUID)")
    fcm_token: str = Field(default="", description="Firebase Cloud Messaging токен (необязательно)")
    tos: str = Field(default="", description="Версия принятых условий использования")
    model: str = Field(default="Linux", description="Модель устройства / платформа")
    serial_number: str = Field(default="", description="Серийный номер (необязательно)")
    locale: str = Field(default="en_US", description="Локаль устройства")


class WarpAccount(BaseModel):
    """Данные зарегистрированного устройства Cloudflare WARP.

    Содержит все параметры, необходимые для построения конфигурации
    WireGuard / AmneziaWG.
    """

    account_id: str = Field(..., alias="id", description="ID аккаунта WARP")
    account_type: str = Field(default="free", description="Тип аккаунта (free / plus / team)")
    private_key: str = Field(..., description="Приватный ключ X25519 (Base64, 32 байта)")
    client_public_key: str = Field(..., description="Публичный ключ клиента (Base64, 32 байта)")
    server_public_key: str = Field(..., description="Публичный ключ сервера WARP (Base64)")
    ipv4_address: str = Field(..., description="IPv4-адрес, назначенный клиенту (/32)")
    ipv6_address: str = Field(..., description="IPv6-адрес, назначенный клиенту (/128)")
    endpoint: str = Field(default="engage.cloudflareclient.com:2408", description="Endpoint сервера WARP")
    enabled: bool = Field(default=True, description="Активен ли аккаунт")

    model_config = {"populate_by_name": True}


class WireGuardConfig(BaseModel):
    """Полная конфигурация WireGuard для подключения к WARP.

    Эти параметры формируют итоговый .conf-файл, совместимый
    со стандартным WireGuard и AmneziaWG (в режиме совместимости).
    """

    # --- Секция [Interface] ---
    private_key: str = Field(..., description="Приватный ключ клиента")
    ipv4_address: str = Field(..., description="IPv4-адрес интерфейса")
    ipv6_address: str = Field(..., description="IPv6-адрес интерфейса")
    dns: str = Field(default="1.1.1.1, 1.0.0.1", description="DNS-серверы")
    mtu: int = Field(default=1280, description="MTU интерфейса")

    # --- Секция [Peer] ---
    server_public_key: str = Field(..., description="Публичный ключ сервера WARP")
    endpoint: str = Field(..., description="Адрес и порт endpoint")
    allowed_ips: str = Field(default="0.0.0.0/0, ::/0", description="Разрешённые IP")
    persistent_keepalive: int = Field(default=0, description="Интервал keepalive (0 = откл.)")


class AmneziaWGConfig(WireGuardConfig):
    """Расширенная конфигурация AmneziaWG 2.0.

    Наследует все поля WireGuardConfig и добавляет параметры обфускации.

    ВАЖНО: При подключении к Cloudflare WARP все параметры обфускации
    должны быть равны 0. Ненулевые значения изменяют wire-формат пакетов
    и несовместимы со стандартным WireGuard-сервером WARP.
    """

    # --- Параметры обфускации AmneziaWG ---
    jc: int = Field(default=0, ge=0, le=255, description="Junk packet count")
    jmin: int = Field(default=0, ge=0, le=1280, description="Min junk packet size")
    jmax: int = Field(default=0, ge=0, le=1280, description="Max junk packet size")
    s1: int = Field(default=0, ge=0, le=255, description="Transport header start byte")
    s2: int = Field(default=0, ge=0, le=255, description="Transport header end byte")
    h1: int = Field(default=0, ge=0, le=255, description="Transport header value 1")
    h2: int = Field(default=0, ge=0, le=255, description="Transport header value 2")
    h3: int = Field(default=0, ge=0, le=255, description="Transport header value 3")
    h4: int = Field(default=0, ge=0, le=255, description="Transport header value 4")

    @field_validator("jmax")
    @classmethod
    def validate_jmax_ge_jmin(cls, v, info):
        """Проверить, что jmax >= jmin, если оба заданы."""
        jmin = info.data.get("jmin", 0)
        if v < jmin:
            raise ValueError(f"jmax ({v}) must be >= jmin ({jmin})")
        return v