"""
src/logger.py — настройка логирования.

Обеспечивает единый формат логов для всех модулей, поддержку вывода
в консоль и/или файл, а также возможность динамической настройки уровня.
"""

import logging
import sys
from pathlib import Path
from typing import Optional


# Флаг, чтобы не настраивать logging повторно при множественных импортах.
_configured = False


def setup_logging(
    level: str = "INFO",
    log_format: str = "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    log_file: Optional[str] = None,
) -> logging.Logger:
    """Настроить корневой логгер проекта.

    Параметры:
        level: Уровень логирования (DEBUG, INFO, WARNING, ERROR).
        log_format: Формат записей лога.
        log_file: Путь к файлу лога. Если None — только консоль.

    Возвращает:
        Настроенный корневой логгер.
    """
    global _configured

    if _configured:
        # Если уже настроен — просто обновляем уровень.
        logging.getLogger().setLevel(getattr(logging, level.upper(), logging.INFO))
        return logging.getLogger()

    root_logger = logging.getLogger()
    root_logger.setLevel(getattr(logging, level.upper(), logging.INFO))

    formatter = logging.Formatter(log_format, datefmt="%Y-%m-%d %H:%M:%S")

    # Консольный обработчик (stderr).
    console_handler = logging.StreamHandler(sys.stderr)
    console_handler.setFormatter(formatter)
    root_logger.addHandler(console_handler)

    # Файловый обработчик (если указан путь).
    if log_file:
        log_path = Path(log_file)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_path, encoding="utf-8")
        file_handler.setFormatter(formatter)
        root_logger.addHandler(file_handler)

    _configured = True
    return root_logger


def get_logger(name: str) -> logging.Logger:
    """Получить дочерний логгер по имени модуля.

    Параметры:
        name: Обычно __name__ вызывающего модуля.

    Возвращает:
        Экземпляр logging.Logger.
    """
    return logging.getLogger(name)
