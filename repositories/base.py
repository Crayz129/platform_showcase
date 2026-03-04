"""
Async Base Repository для CRUD операций с асинхронной SQLAlchemy.
"""

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import Base


class AsyncBaseRepository[
    ModelType: Base, CreateSchemaType: BaseModel, UpdateSchemaType: BaseModel
]:
    """
    Async base repository для CRUD операций.

    Паттерн: Generic repository с Type Vars для type safety.
    """

    def __init__(self, model: type[ModelType]):
        """
        :param model: SQLAlchemy model class
        """
        self.model = model

    async def get(self, db: AsyncSession, id: int) -> ModelType | None:
        """Получить объект по ID"""
        result = await db.execute(select(self.model).where(self.model.id == id))
        return result.scalar_one_or_none()

    async def get_all(self, db: AsyncSession) -> list[ModelType]:
        """Получить все объекты"""
        result = await db.execute(select(self.model))
        return list(result.scalars().all())

    async def create(self, db: AsyncSession, *, obj_in: CreateSchemaType) -> ModelType:
        """Создать новый объект"""
        obj_in_data = obj_in.model_dump(exclude_unset=True)
        db_obj = self.model(**obj_in_data)
        db.add(db_obj)
        await db.commit()
        await db.refresh(db_obj)
        return db_obj

    async def update(
        self, db: AsyncSession, *, obj_in: UpdateSchemaType, id: int
    ) -> ModelType | None:
        """Обновить объект по ID"""
        db_obj = await self.get(db, id)
        if not db_obj:
            return None

        obj_data = obj_in.model_dump(exclude_unset=True)

        for key, value in obj_data.items():
            setattr(db_obj, key, value)

        db.add(db_obj)
        await db.commit()
        await db.refresh(db_obj)
        return db_obj

    async def delete(self, db: AsyncSession, *, id: int) -> ModelType | None:
        """Удалить объект по ID"""
        db_obj = await self.get(db, id)
        if not db_obj:
            return None

        await db.delete(db_obj)
        await db.commit()
        return db_obj
