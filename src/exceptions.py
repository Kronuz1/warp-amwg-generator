"""
src/exceptions.py — иерархия исключений проекта.

Все кастомные исключения наследуются от WarpGeneratorError, что позволяет
перехватывать их одним блоком except на верхнем уровне.
"""


class WarpGeneratorError(Exception):
    """Базовое исключение для всех ошибок генератора."""

    def __init__(self, message: str, *args, **kwargs) -> None:
        self.message = message
        self.context = kwargs  # дополнительный контекст для логирования
        super().__init__(message, *args)

    def __str__(self) -> str:
        parts = [self.message]
        for key, value in self.context.items():
            parts.append(f" ({key}={value})")
        return "".join(parts)


class RegistrationError(WarpGeneratorError):
    """Ошибка при регистрации устройства в Cloudflare WARP API.

    Возникает при сетевых сбоях, неверном ответе сервера или
    превышении лимита повторных попыток.
    """
    pass


class ConfigurationError(WarpGeneratorError):
    """Ошибка при генерации конфигурационного файла.

    Возникает при отсутствии обязательных полей, неверном формате
    ключей или несовместимости параметров.
    """
    pass


class ValidationError(WarpGeneratorError):
    """Ошибка валидации данных (ключи, адреса, параметры).

    Возникает при проверке формата Base64-ключей, IP-адресов,
    параметров обфускации AmneziaWG и т.д.
    """
    pass


class CompatibilityError(WarpGeneratorError):
    """Ошибка несовместимости параметров.

    Возникает при попытке использовать ненулевые параметры обфускации
    AmneziaWG с сервером Cloudflare WARP (стандартный WireGuard).
    """
    pass
