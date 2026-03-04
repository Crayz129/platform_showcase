"""
Async User Repository для работы с пользователями.
"""

from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import joinedload

from ..models import User, UserProgram
from ..password import get_password_hash, verify_password
from ..schemas import UserCreate, UserUpdate
from ..utils.phone_utils import normalize_phone
from .async_base import AsyncBaseRepository


class InvalidPasswordError(Exception):
    """Текущий пароль не совпадает."""


class InsufficientPermissionsError(Exception):
    """Недостаточно прав для выполнения операции."""


class AsyncUserRepository(AsyncBaseRepository[User, UserCreate, UserUpdate]):
    """Async repository для работы с пользователями"""

    def __init__(self):
        super().__init__(User)

    async def get_by_email(self, db: AsyncSession, email: str) -> User | None:
        """Получить пользователя по email"""
        result = await db.execute(select(User).where(User.email == email))
        return result.scalars().first()

    async def get_by_phone(self, db: AsyncSession, phone: str) -> User | None:
        """Получить пользователя по номеру телефона"""
        result = await db.execute(select(User).where(User.phone == str(phone)))
        return result.scalars().first()

    async def get(self, db: AsyncSession, id: int) -> User | None:
        """Получить пользователя по ID с программами"""
        result = await db.execute(
            select(User)
            .options(joinedload(User.user_programs).joinedload(UserProgram.program))
            .where(User.id == id)
        )
        return result.unique().scalars().first()

    async def get_all(self, db: AsyncSession) -> list[User]:
        """Получить всех пользователей с программами"""
        result = await db.execute(
            select(User).options(
                joinedload(User.user_programs).joinedload(UserProgram.program)
            )
        )
        return list(result.unique().scalars().all())

    async def create(
        self, db: AsyncSession, *, obj_in: UserCreate
    ) -> User:
        """Создать нового пользователя"""
        obj_data = obj_in.model_dump()
        password_plain = obj_data.pop("password")
        obj_data["hashed_password"] = get_password_hash(password_plain)
        obj_data["role"] = "user"

        if obj_data.get("phone"):
            obj_data["phone"] = normalize_phone(str(obj_data["phone"]))

        db_obj = self.model(**obj_data)
        db.add(db_obj)
        await db.commit()
        await db.refresh(db_obj)
        return db_obj

    async def update(
        self, db: AsyncSession, *, obj_in: UserUpdate, id: int, user_role: str = "user"
    ) -> User | None:
        """Обновить пользователя с возможностью изменения пароля"""
        result = await db.execute(select(User).where(User.id == id))
        db_obj = result.scalars().first()
        if not db_obj:
            return None

        obj_data = obj_in.model_dump(exclude_unset=True)

        if "password" in obj_data and obj_data["password"]:
            password_plain = obj_data.pop("password")
            current_password = obj_data.pop("current_password", None)

            if current_password and not verify_password(
                current_password, db_obj.hashed_password
            ):
                raise InvalidPasswordError("Current password is incorrect")

            obj_data["hashed_password"] = get_password_hash(password_plain)
        elif "password" in obj_data and not obj_data["password"]:
            obj_data.pop("password")
            obj_data.pop("current_password", None)

        if obj_in.role and user_role != "admin":
            obj_data["role"] = db_obj.role
            raise InsufficientPermissionsError("Not enough permissions")

        obj_data = {k: v for k, v in obj_data.items() if v is not None}

        if obj_in.email_verified is not None:
            if obj_in.email_verified:
                obj_data["email_verified_at"] = datetime.now(UTC)
            else:
                obj_data["email_verified_at"] = None

        if "phone" in obj_data and obj_data["phone"]:
            obj_data["phone"] = normalize_phone(str(obj_data["phone"]))

        for key, value in obj_data.items():
            setattr(db_obj, key, value)

        db.add(db_obj)
        await db.commit()
        await db.refresh(db_obj)
        return db_obj


async_user_repo = AsyncUserRepository()
