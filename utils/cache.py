"""
Async Cache Utilities для кеширования результатов эндпоинтов.

Паттерн: Decorator pattern с graceful degradation
"""

import datetime
import functools
import hashlib
import logging
import typing
from collections.abc import Callable
from typing import Any

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings

logger = logging.getLogger(__name__)

# Sentinel для кеширования None-результатов.
# json.loads(json.dumps(None)) == None, поэтому "ключ есть, значение null"
# неотличимо от "ключ отсутствует" через get_json. Храним маркер вместо None.
_NONE_SENTINEL = {"__cached_none__": True}


def make_cache_key(prefix: str, *args, **kwargs) -> str:
    """
    Генерация ключа кеша из аргументов функции.

    Исключает из ключа:
    - AsyncSession (db parameter)
    - Request (request parameter)
    - User objects (current_user parameter)

    Args:
        prefix: Префикс ключа (например, "articles:all")
        *args: Позиционные аргументы функции
        **kwargs: Именованные аргументы функции

    Returns:
        Ключ кеша в формате "{CACHE_KEY_PREFIX}:{prefix}:{hash}"
    """
    # Фильтруем аргументы, исключая AsyncSession, Request и другие объекты
    filtered_args = []
    for arg in args:
        if not isinstance(arg, AsyncSession | Request):
            # Для простых типов (int, str) добавляем как есть
            if isinstance(arg, int | str | bool | float):
                filtered_args.append(arg)

    # Фильтруем kwargs
    skip_keys = {"db", "current_user", "request"}
    filtered_kwargs = {
        k: v for k, v in kwargs.items() if k not in skip_keys
    }

    # Создаем строку из аргументов
    key_data = f"{prefix}:{filtered_args}:{sorted(filtered_kwargs.items())}"

    # Хешируем для ограничения длины ключа
    key_hash = hashlib.sha256(key_data.encode()).hexdigest()

    return f"{settings.CACHE_KEY_PREFIX}:{prefix}:{key_hash}"


def cached(ttl: int, key_prefix: str):
    """
    Async декоратор для кеширования результатов функций.

    Применяется к async def эндпоинтам роутеров (НЕ репозиториям).

    Работа:
    1. Генерирует ключ из аргументов
    2. Cache hit → десериализация и возврат
    3. Cache miss → await вызов функции, сериализация, сохранение в Redis
    4. Graceful degradation при ошибках Redis (без лишних PING)

    Args:
        ttl: Time to live в секундах
        key_prefix: Префикс ключа (например, "articles:all")

    Example:
        @cached(ttl=3600, key_prefix="articles:all")
        async def get_all_articles(db: AsyncSession, skip: int = 0):
            ...

    Returns:
        Decorated async function
    """

    def decorator(func: Callable):
        # Получаем аннотацию возвращаемого типа один раз при декорировании
        try:
            return_type = typing.get_type_hints(func).get("return")
        except Exception:
            return_type = None

        @functools.wraps(func)
        async def wrapper(*args, **kwargs):
            # Импортируем здесь, чтобы избежать circular imports
            from ..services.redis_service import redis_service

            # Проверяем, включен ли кеш
            if not settings.CACHE_ENABLED:
                return await func(*args, **kwargs)

            # Генерация ключа кеша
            cache_key = make_cache_key(key_prefix, *args, **kwargs)

            # Попытка получить из кеша (get_json внутри проверяет _available)
            try:
                cached_value = await redis_service.get_json(cache_key)
                if cached_value is not None:
                    logger.debug("Cache hit: %s", cache_key)
                    if cached_value == _NONE_SENTINEL:
                        return None
                    return _deserialize_result(cached_value, return_type)
            except Exception as e:
                logger.warning("Cache get error for key %s: %s", cache_key, e)

            # Cache miss - вызов оригинальной функции
            logger.debug("Cache miss: %s", cache_key)
            result = await func(*args, **kwargs)

            # Сохранение в кеш (set_json внутри проверяет _available)
            try:
                serialized = _NONE_SENTINEL if result is None else _serialize_result(result)
                await redis_service.set_json(cache_key, serialized, ttl)
                logger.debug("Cached result for key %s (TTL: %ds)", cache_key, ttl)
            except Exception as e:
                logger.warning("Cache set error for key %s: %s", cache_key, e)

            return result

        return wrapper

    return decorator


async def invalidate_cache(pattern: str):
    """
    Async инвалидация кеша по паттерну.

    Args:
        pattern: Паттерн ключей для удаления (например, "articles:*")

    Example:
        await invalidate_cache("articles:*")
    """
    from ..services.redis_service import redis_service

    if not settings.CACHE_ENABLED:
        return

    full_pattern = f"{settings.CACHE_KEY_PREFIX}:{pattern}"

    try:
        deleted_count = await redis_service.delete_pattern(full_pattern)
        if deleted_count > 0:
            logger.info("Cache invalidated: %s (%d keys)", full_pattern, deleted_count)
        else:
            logger.debug("No keys to invalidate for pattern: %s", full_pattern)
    except Exception as e:
        logger.error("Cache invalidation error for pattern %s: %s", full_pattern, e)


def invalidate_cache_sync(pattern: str):
    """
    Sync обертка для инвалидации кеша (для использования в sync эндпоинтах).

    Безопасно работает внутри FastAPI, где event loop уже запущен.
    Для async функций используйте ``await invalidate_cache()``.

    Args:
        pattern: Паттерн ключей для удаления (например, "articles:*")

    Example:
        invalidate_cache_sync("articles:*")
    """
    import asyncio

    try:
        loop = asyncio.get_running_loop()
        loop.create_task(invalidate_cache(pattern))
    except RuntimeError:
        # Нет запущенного event loop (например, в тестах или CLI)
        asyncio.run(invalidate_cache(pattern))
    except Exception as e:
        logger.error("Sync cache invalidation error for pattern %s: %s", pattern, e)


def _deserialize_result(data: Any, return_type: Any) -> Any:
    """
    Реконструкция Pydantic моделей из кешированных dict/JSON данных.

    Обеспечивает согласованность типа возврата при cache hit и cache miss.

    Обрабатывает:
    - list[SomePydanticModel] → список экземпляров модели
    - SomePydanticModel       → единичный экземпляр модели
    - Прочие типы             → данные as-is

    Args:
        data:        Данные из Redis (dict или list of dicts)
        return_type: Аннотация возвращаемого типа функции (из typing.get_type_hints)

    Returns:
        Pydantic модель(и) или исходные данные
    """
    if return_type is None or data is None:
        return data

    origin = typing.get_origin(return_type)
    type_args = typing.get_args(return_type)

    # list[SomePydanticModel]
    if origin is list and type_args:
        model_class = type_args[0]
        if hasattr(model_class, "model_validate") and isinstance(data, list):
            return [model_class.model_validate(item) for item in data]

    # SomePydanticModel (прямой экземпляр)
    if hasattr(return_type, "model_validate") and isinstance(data, dict):
        return return_type.model_validate(data)

    return data


def _serialize_value(val: Any) -> Any:
    """Конвертация типов, не поддерживаемых json.dumps."""
    if isinstance(val, datetime.datetime):
        return val.isoformat()
    if isinstance(val, datetime.date):
        return val.isoformat()
    return val


def _serialize_single(item: Any) -> Any:
    """
    Сериализация одного объекта в JSON-совместимый тип.

    Приоритет обработки:
    1. Pydantic model (model_dump)
    2. SQLAlchemy ORM object (__table__)
    3. Простой тип — возвращается as-is
    """
    if hasattr(item, "model_dump"):
        return item.model_dump(mode="json")
    if hasattr(item, "__table__"):  # SQLAlchemy ORM object
        return {
            c.name: _serialize_value(getattr(item, c.name))
            for c in item.__table__.columns
        }
    return item


def _serialize_result(result: Any) -> Any:
    """
    Сериализация результата для сохранения в Redis.

    Обрабатывает:
    - Pydantic models (через model_dump(mode='json'))
    - SQLAlchemy ORM objects (через __table__.columns)
    - Списки любых из вышеперечисленных типов
    - Простые типы (уже сериализуются json.dumps)

    Args:
        result: Результат функции

    Returns:
        Сериализуемый объект
    """
    if isinstance(result, list):
        return [_serialize_single(item) for item in result]
    return _serialize_single(result)
