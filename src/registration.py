"""
src/registration.py — модуль регистрации устройства в Cloudflare WARP.

Этот модуль реализует взаимодействие с API регистрации Cloudflare WARP
(api.cloudflareclient.com) — тем же endpoint, который использует официальный
клиент WARP.

ВАЖНОЕ ЗАМЕЧАНИЕ О СТАТУСЕ API:
================================
Cloudflare не предоставляет официально документированный публичный API
для сторонней регистрации устройств. Endpoint api.cloudflareclient.com
используется внутренне официальным клиентом WARP и не задокументирован
для внешних разработчиков. Использование этого endpoint сторонними
утилитами может рассматриваться как использование неофициального метода.

Если вам требуется строго официальная регистрация, используйте
официальный клиент WARP (https://1.1.1.1/) и извлеките конфигурацию
из его локальных файлов:
  - Linux: /var/lib/cloudflare-warp/warp/config.json
  - Windows: %LOCALAPPDATA%\Cloudflare\WARP\config.json

Этот модуль предоставляет оба пути:
1. API-регистрация (через api.cloudflareclient.com) — для образовательных целей.
2. Импорт локальной конфигурации — для строго официального использования.
"""

from __future__ import annotations

import json
import time
import uuid
from pathlib import Path
from typing import Any, Dict, Optional

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from .exceptions import RegistrationError
from .logger import get_logger
from .models import RegistrationRequest, WarpAccount
from .utils import generate_keypair, load_json, validate_base64_key
from .validator import validate_warp_account

logger = get_logger(__name__)


# ---------------------------------------------------------------------------
# Константы API
# ---------------------------------------------------------------------------

# Базовый URL API — тот же, что использует официальный клиент WARP.
API_BASE_URL = "https://api.cloudflareclient.com"

# Версия API клиента (CF-Client-Version). Официальный клиент отправляет
# эту версию в заголовке. Несовпадение версий может привести к отклонению.
API_CLIENT_VERSION = "0.230.0"

# Заголовки по умолчанию, имитирующие официальный клиент.
# Официальный клиент WARP (Android) использует OkHttp, и сервер API
# ожидает соответствующий User-Agent. Нестандартный UA может привести
# к отклонению запроса (HTTP 400, code 1000).
DEFAULT_HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json",
    "CF-Client-Version": API_CLIENT_VERSION,
    "User-Agent": "okhttp/3.12.1",
    "Connection": "keep-alive",
}


class WarpRegistrar:
    """Клиент для регистрации устройств в Cloudflare WARP API.

    Предоставляет методы для:
    - Регистрации нового устройства (получение config-параметров).
    - Импорта существующей конфигурации из локальных файлов официального клиента.
    - Повторных попыток при сетевых ошибках.
    """

    def __init__(
        self,
        base_url: str = API_BASE_URL,
        client_version: str = API_CLIENT_VERSION,
        max_retries: int = 3,
        retry_backoff_base: float = 1.5,
        retry_backoff_max: float = 30.0,
        connect_timeout: int = 10,
        read_timeout: int = 30,
    ) -> None:
        """Инициализировать регистратор.

        Параметры:
            base_url: Базовый URL API.
            client_version: Версия клиента (CF-Client-Version).
            max_retries: Максимальное количество повторных попыток.
            retry_backoff_base: База экспоненциальной задержки.
            retry_backoff_max: Максимальная задержка между попытками.
            connect_timeout: Таймаут подключения (сек).
            read_timeout: Таймаут чтения (сек).
        """
        self.base_url = base_url.rstrip("/")
        self.client_version = client_version
        self.max_retries = max_retries
        self.retry_backoff_base = retry_backoff_base
        self.retry_backoff_max = retry_backoff_max
        self.connect_timeout = connect_timeout
        self.read_timeout = read_timeout

        # Создаём HTTP-сессию с автоматическими retry на уровне urllib3.
        self.session = self._create_session()

    def _create_session(self) -> requests.Session:
        """Создать requests.Session с настроенными retry и adapter.

        Retry на уровне urllib3 покрывает сетевые ошибки (connection reset,
        timeout, 5xx). Дополнительные retry на уровне приложения реализованы
        в методе _request_with_retry.
        """
        session = requests.Session()
        session.headers.update(DEFAULT_HEADERS)
        session.headers["CF-Client-Version"] = self.client_version

        retry = Retry(
            total=self.max_retries,
            backoff_factor=self.retry_backoff_base,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=["GET", "POST", "PATCH"],
            raise_on_status=False,
        )

        adapter = HTTPAdapter(max_retries=retry)
        session.mount("https://", adapter)
        session.mount("http://", adapter)

        return session

    def _request_with_retry(
        self,
        method: str,
        endpoint: str,
        json_body: Optional[Dict[str, Any]] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Выполнить HTTP-запрос с повторными попытками на уровне приложения.

        Этот метод дополняет retry urllib3 логикой на уровне приложения:
        - Экспоненциальная задержка между попытками.
        - Логирование каждой попытки.
        - Прерывание при невосстановимых ошибках (4xx кроме 429).

        Параметры:
            method: HTTP-метод ("POST", "GET", "PATCH").
            endpoint: Путь endpoint (без base_url).
            json_body: Тело запроса (для POST/PATCH).
            extra_headers: Дополнительные заголовки.

        Возвращает:
            Распарсенный JSON-ответ.

        Raises:
            RegistrationError: При исчерпании попыток или невосстановимой ошибке.
        """
        url = f"{self.base_url}{endpoint}"
        headers = {**self.session.headers}
        if extra_headers:
            headers.update(extra_headers)

        last_error: Optional[Exception] = None

        for attempt in range(1, self.max_retries + 1):
            try:
                logger.debug(
                    "Запрос %s %s (попытка %d/%d)",
                    method, url, attempt, self.max_retries,
                )

                response = self.session.request(
                    method=method,
                    url=url,
                    # Используем data= вместо json= для полного контроля
                    # над сериализацией. json= может добавлять пробелы или
                    # изменять формат, что чувствительные API могут отклонить.
                    data=json.dumps(json_body, separators=(',', ':')) if json_body else None,
                    headers={**headers, "Content-Type": "application/json; charset=utf-8"},
                    timeout=(self.connect_timeout, self.read_timeout),
                )

                # Логируем статус.
                logger.debug("Ответ: HTTP %d", response.status_code)

                # Успешный ответ.
                if response.status_code in (200, 201):
                    return response.json()

                # 4xx (кроме 429) — невосстановимая ошибка.
                if 400 <= response.status_code < 500 and response.status_code != 429:
                    error_body = response.text[:2000]
                    # Логируем полный ответ и заголовки для диагностики.
                    logger.error("HTTP %d — полный ответ:", response.status_code)
                    logger.error("  Body: %s", error_body)
                    logger.error("  Response headers: %s", dict(response.headers))
                    logger.error("  Request URL: %s %s", method, url)
                    logger.error("  Request headers: %s", {k: v for k, v in headers.items() if k.lower() not in ('authorization',)})
                    raise RegistrationError(
                        f"API вернул HTTP {response.status_code}: {error_body}",
                        status_code=response.status_code,
                        endpoint=endpoint,
                    )

                # 5xx или 429 — повторяем.
                last_error = RegistrationError(
                    f"Повторяемая ошибка: HTTP {response.status_code}",
                    status_code=response.status_code,
                    attempt=attempt,
                )
                logger.warning(
                    "HTTP %d на попытке %d — повтор через задержку",
                    response.status_code, attempt,
                )

            except requests.exceptions.ConnectionError as exc:
                last_error = RegistrationError(f"Сетевая ошибка: {exc}", attempt=attempt)
                logger.warning("ConnectionError на попытке %d: %s", attempt, exc)

            except requests.exceptions.Timeout as exc:
                last_error = RegistrationError(f"Таймаут: {exc}", attempt=attempt)
                logger.warning("Timeout на попытке %d: %s", attempt, exc)

            except RegistrationError as exc:
                # Если это 4xx — пробрасываем сразу.
                if exc.context.get("status_code", 0) in range(400, 500) and \
                   exc.context.get("status_code", 0) != 429:
                    raise
                last_error = exc
                logger.warning("Повторяемая ошибка на попытке %d: %s", attempt, exc)

            # Экспоненциальная задержка перед следующей попыткой.
            if attempt < self.max_retries:
                delay = min(
                    self.retry_backoff_base ** attempt,
                    self.retry_backoff_max,
                )
                logger.debug("Ожидание %.2f сек перед повторной попыткой", delay)
                time.sleep(delay)

        # Все попытки исчерпаны.
        raise RegistrationError(
            f"Исчерпаны все {self.max_retries} попыток запроса к {endpoint}",
            last_error=str(last_error),
        )

    # -----------------------------------------------------------------------
    # Регистрация нового устройства
    # -----------------------------------------------------------------------

    def register_device(
        self,
        private_key: Optional[str] = None,
        public_key: Optional[str] = None,
        model: str = "Linux",
        locale: str = "en_US",
    ) -> WarpAccount:
        """Зарегистрировать новое устройство в Cloudflare WARP.

        Процесс:
        1. Генерация пары ключей X25519 (ес��и не предоставлены).
        2. POST-запрос к /v0a230/reg с публичным ключом и метаданными.
        3. Парсинг ответа в WarpAccount.
        4. Валидация полученных данных.

        Параметры:
            private_key: Существующий приватный ключ (Base64). Если None — генерируется.
            public_key: Существующий публичный ключ (Base64). Если None — генерируется.
            model: Идентификатор платформы/устройства.
            locale: Локаль устройства.

        Возвращает:
            WarpAccount с параметрами подключения.

        Raises:
            RegistrationError: При ошибке регистрации.
        """
        logger.info("Начало регистрации устройства в WARP API")

        # Генерация или использование предоставленных ключей.
        if private_key and public_key:
            logger.info("Используются предоставленные ключи")
            validate_base64_key(private_key)
            validate_base64_key(public_key)
        else:
            keypair = generate_keypair()
            private_key = keypair["private_key"]
            public_key = keypair["public_key"]
            logger.info("Сгенерирована новая пара ключей X25519 (pub=%s...)", public_key[:8])

        # Формирование тела запроса.
        # ВАЖНО: install_id должен быть пустой строкой для новой регистрации.
        # UUID генерируется сервером и возвращается в ответе, а не отправляется
        # клиентом. Ранее мы отправляли UUID, что приводило к HTTP 400 (code 1000).
        # model="PC" — стандартное значение, используемое десктопным клиентом WARP.
        request_body = {
            "key": public_key,
            "install_id": "",
            "fcm_token": "",
            "tos": "",
            "model": model,
            "serial_number": "",
            "locale": locale,
        }

        # Детальное логирование тела запроса для диагностики.
        # Маскируем ключ в логе (показываем только первые 8 символов).
        log_body = {**request_body, "key": public_key[:8] + "..."}
        logger.info("Тело запроса: %s", json.dumps(log_body, ensure_ascii=False))
        logger.info("Приватный ключ (pub=%s...)", public_key[:8])

        # Выполнение запроса.
        # Endpoint: /v0a230/reg — регистрация нового устройства.
        # Версия в пути (v0a230) соответствует CF-Client-Version.
        # Формат версии: MAJOR.MINOR.PATCH (например 0.230.0).
        # В URL используется minor-часть: /v0a{minor}/reg → /v0a230/reg.
        version_parts = self.client_version.split(".")
        minor_version = version_parts[1] if len(version_parts) >= 2 else version_parts[0]
        endpoint_path = f"/v0a{minor_version}/reg"

        logger.info("Endpoint: %s%s", self.base_url, endpoint_path)
        logger.info("Headers: CF-Client-Version=%s, User-Agent=%s",
                    self.client_version, self.session.headers.get("User-Agent", "?"))

        try:
            response_data = self._request_with_retry(
                method="POST",
                endpoint=endpoint_path,
                json_body=request_body,
            )
        except RegistrationError:
            raise
        except Exception as exc:
            raise RegistrationError(
                f"Непредвиденная ошибка при регистрации: {exc}",
                endpoint=endpoint_path,
            ) from exc

        # Парсинг ответа в WarpAccount.
        try:
            account = self._parse_registration_response(
                response_data=response_data,
                private_key=private_key,
                public_key=public_key,
            )
        except Exception as exc:
            raise RegistrationError(f"Ошибка парсинга ответа регистрации: {exc}") from exc

        # Валидация полученных данных.
        validate_warp_account(account.model_dump(by_alias=True))

        logger.info("Регистрация успешна (account_id=%s)", account.account_id)
        return account

    def _parse_registration_response(
        self,
        response_data: Dict[str, Any],
        private_key: str,
        public_key: str,
    ) -> WarpAccount:
        """Распарсить JSON-ответ API регистрации в модель WarpAccount.

        Ответ API содержит поля:
          - id: ID аккаунта.
          - account.client_id: ID клиента (используется в некоторых запросах).
          - config.peers[0]: Параметры WireGuard-пира.
            - endpoint: host:port сервера.
            - public_key: Публичный ключ сервера.
            - reserved: Зарезервированные байты (не используются в стандартном WireGuard).
          - config.interface.addresses: IPv4 и IPv6 адреса.
          - config.client_id: ID клиента для API-вызовов.

        Параметры:
            response_data: Сырой JSON-ответ от API.
            private_key: Приватный ключ клиента (не возвращается сервером).
            public_key: Публичный ключ клиента.

        Возвращает:
            WarpAccount с заполненными полями.
        """
        config = response_data.get("config", {})
        peers = config.get("peers", [])

        if not peers:
            raise RegistrationError("В ответе отсутствует секция peers")

        peer = peers[0]
        addresses = config.get("interface", {}).get("addresses", {})

        # IPv4 и IPv6 адреса.
        ipv4 = addresses.get("v4", "")
        ipv6 = addresses.get("v6", "")

        if not ipv4 or not ipv6:
            raise RegistrationError("В ответе отсутствуют IPv4/IPv6 адреса")

        # Публичный ключ сервера.
        server_public_key = peer.get("public_key", "")
        if not server_public_key:
            raise RegistrationError("В ответе отсутствует публичный ключ сервера")

        # Endpoint.
        endpoint = peer.get("endpoint", "")
        if not endpoint:
            endpoint = "engage.cloudflareclient.com:2408"

        account = WarpAccount(
            id=response_data.get("id", ""),
            private_key=private_key,
            client_public_key=public_key,
            server_public_key=server_public_key,
            ipv4_address=ipv4,
            ipv6_address=ipv6,
            endpoint=endpoint,
            account_type=response_data.get("account", {}).get("account_type", "free"),
            enabled=True,
        )

        return account

    # -----------------------------------------------------------------------
    # Импорт локальной конфигурации (строго официальный путь)
    # -----------------------------------------------------------------------

    @staticmethod
    def import_local_config(config_path: str | Path) -> WarpAccount:
        """Импортировать конфигурацию из локальных файлов официального клиента WARP.

        Это СТРОГО ОФИЦИАЛЬНЫЙ путь получения параметров:
        1. Установите официальный клиент WARP с https://1.1.1.1/
        2. Выполните регистрацию через официальный клиент.
        3. Импортируйте локальный конфиг через этот метод.

        Пути к локальным файлам:
          - Linux: /var/lib/cloudflare-warp/warp/config.json
          - Windows: %LOCALAPPDATA%\Cloudflare\WARP\config.json
          - macOS: /Library/Application Support/Cloudflare/warp/config.json

        Параметры:
            config_path: Путь к config.json официального клиента.

        Возвращает:
            WarpAccount с параметрами из локальной конфигурации.

        Raises:
            RegistrationError: При ошибке чтения/парсинга.
        """
        config_path = Path(config_path)
        logger.info("Импорт локальной конфигурации WARP из %s", config_path)

        if not config_path.exists():
            raise RegistrationError(
                f"Файл конфигурации не найден: {config_path}. "
                "Убедитесь, что официальный клиент WARP установлен и зарегистрирован."
            )

        try:
            data = load_json(config_path)
        except Exception as exc:
            raise RegistrationError(f"Ошибка чтения конфигурации: {exc}") from exc

        # Структура config.json официального клиента:
        # {
        #   "device": {"config": {"interface": {"addresses": {...}}, "peers": [...]}},
        #   "private_key": "...",
        #   "public_key": "..."
        # }

        device_config = data.get("device", {}).get("config", data.get("config", {}))
        peers = device_config.get("peers", [])
        addresses = device_config.get("interface", {}).get("addresses", {})

        if not peers:
            raise RegistrationError("В локальном конфиге отсутствует секция peers")

        peer = peers[0]

        account = WarpAccount(
            id=data.get("device", {}).get("id", data.get("id", "")),
            private_key=data.get("private_key", ""),
            client_public_key=data.get("public_key", ""),
            server_public_key=peer.get("public_key", ""),
            ipv4_address=addresses.get("v4", ""),
            ipv6_address=addresses.get("v6", ""),
            endpoint=peer.get("endpoint", "engage.cloudflareclient.com:2408"),
            account_type=data.get("account", {}).get("account_type", "free"),
            enabled=True,
        )

        validate_warp_account(account.model_dump(by_alias=True))
        logger.info("Локальная конфигурация импортирована (id=%s)", account.account_id)
        return account