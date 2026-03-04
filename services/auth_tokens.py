"""
Async-сервис для работы с токенами аутентификации
"""

import logging
import secrets
import string
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import AuthToken

logger = logging.getLogger(__name__)


class AsyncAuthTokenService:
    """Async-сервис для создания и проверки токенов"""

    # Типы токенов (те же константы, что и в sync-версии)
    EMAIL_VERIFICATION = "email_verification"
    PASSWORD_RESET = "password_reset"
    ONE_TIME_PASSWORD = "one_time_password"
    AUTO_LOGIN = "auto_login"
    PROGRAM_JOIN = "program_join"

    # Время жизни токенов
    TOKEN_LIFETIMES = {
        EMAIL_VERIFICATION: timedelta(hours=24),
        PASSWORD_RESET: timedelta(hours=1),
        ONE_TIME_PASSWORD: timedelta(minutes=10),
        AUTO_LOGIN: timedelta(hours=48),
        PROGRAM_JOIN: timedelta(hours=24),
    }

    # TTL для токенов автологина, генерируемых администратором вручную.
    # Намеренно длиннее стандартного AUTO_LOGIN — позволяет выдавать
    # долгосрочный доступ для поддержки/демонстрации.
    ADMIN_AUTOLOGIN_TTL_HOURS: int = 1000

    def __init__(self, db: AsyncSession):
        self.db = db

    def generate_token(self, token_type: str, length: int = 32) -> str:
        """Генерация случайного токена (sync — нет I/O).

        Для ONE_TIME_PASSWORD генерируется 6-значный цифровой код;
        параметр length в этом случае игнорируется намеренно.
        """
        if token_type == self.ONE_TIME_PASSWORD:
            return "".join(secrets.choice(string.digits) for _ in range(6))
        alphabet = string.ascii_letters + string.digits
        return "".join(secrets.choice(alphabet) for _ in range(length))

    async def create_token(
        self,
        user_id: int,
        token_type: str,
        email: str | None = None,
        custom_ttl: timedelta | None = None,
    ) -> AuthToken:
        """Создание нового токена.

        DELETE старых + INSERT нового выполняются в одной транзакции,
        чтобы исключить race condition при параллельных запросах.
        """
        ttl = custom_ttl or self.TOKEN_LIFETIMES.get(token_type)
        if ttl is None:
            raise ValueError(f"Unknown token_type: {token_type!r}")

        token_value = self.generate_token(token_type)
        expires_at = datetime.now(UTC) + ttl

        async with self.db.begin_nested():
            # Удаляем старые неиспользованные токены этого типа
            await self.db.execute(
                delete(AuthToken).where(
                    AuthToken.user_id == user_id,
                    AuthToken.token_type == token_type,
                    AuthToken.used.is_(False),
                )
            )

            auth_token = AuthToken(
                user_id=user_id,
                token=token_value,
                token_type=token_type,
                email=email,
                expires_at=expires_at,
            )
            self.db.add(auth_token)

        await self.db.commit()
        await self.db.refresh(auth_token)

        return auth_token

    async def verify_token(self, token: str, token_type: str) -> AuthToken | None:
        """Проверка и использование токена"""
        result = await self.db.execute(
            select(AuthToken).where(
                AuthToken.token == token,
                AuthToken.token_type == token_type,
                AuthToken.used.is_(False),
                AuthToken.expires_at > datetime.now(UTC),
            )
        )
        auth_token = result.scalars().first()

        if auth_token:
            auth_token.used = True
            auth_token.used_at = datetime.now(UTC)
            await self.db.commit()

        return auth_token

    async def is_token_valid(self, token: str, token_type: str) -> bool:
        """Проверка валидности токена без его использования"""
        result = await self.db.execute(
            select(AuthToken).where(
                AuthToken.token == token,
                AuthToken.token_type == token_type,
                AuthToken.used.is_(False),
                AuthToken.expires_at > datetime.now(UTC),
            )
        )
        auth_token = result.scalars().first()
        return auth_token is not None

    async def cleanup_expired_tokens(self) -> None:
        """Очистка истёкших токенов"""
        await self.db.execute(
            delete(AuthToken)
            .where(AuthToken.expires_at < datetime.now(UTC))
            .execution_options(synchronize_session=False)
        )
        await self.db.commit()

    async def generate_autologin_token(
        self,
        target_user_id: int,
        admin_user_id: int,
        ttl_hours: int = ADMIN_AUTOLOGIN_TTL_HOURS,
    ) -> AuthToken:
        """Генерация токена автологина для пользователя"""
        custom_ttl = timedelta(hours=ttl_hours)

        auth_token = await self.create_token(
            user_id=target_user_id, token_type=self.AUTO_LOGIN, custom_ttl=custom_ttl
        )

        logger.warning(
            f"SECURITY: Admin user_id={admin_user_id} generated autologin token "
            f"for user_id={target_user_id}, expires_at={auth_token.expires_at}, "
            f"token_id={auth_token.id}"
        )

        return auth_token

    async def validate_autologin_token(self, token: str) -> AuthToken | None:
        """Проверка токена автологина БЕЗ его использования"""
        result = await self.db.execute(
            select(AuthToken).where(
                AuthToken.token == token,
                AuthToken.token_type == self.AUTO_LOGIN,
                AuthToken.used.is_(False),
                AuthToken.expires_at > datetime.now(UTC),
            )
        )
        auth_token = result.scalars().first()

        if auth_token:
            logger.warning(
                f"SECURITY: Autologin token used for user_id={auth_token.user_id}, "
                f"token_id={auth_token.id}, expires_at={auth_token.expires_at}"
            )

        return auth_token

    async def revoke_autologin_tokens_for_user(self, user_id: int) -> int:
        """Отзыв всех токенов автологина для пользователя (включая истёкшие)"""
        result = await self.db.execute(
            delete(AuthToken).where(
                AuthToken.user_id == user_id,
                AuthToken.token_type == self.AUTO_LOGIN,
            )
        )

        await self.db.commit()

        revoked_count = result.rowcount
        logger.info(
            f"SECURITY: Revoked {revoked_count} autologin tokens for user_id={user_id}"
        )

        return revoked_count
