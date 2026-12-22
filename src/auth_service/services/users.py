"""Reading users (for other services)."""

import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from auth_service.db import repos
from auth_service.db.models import User


async def find_user(session: AsyncSession, user_id: uuid.UUID) -> User | None:
    """The user, or None if there is no such user. Postgres only."""
    return await repos.get_user_by_id(session, user_id)
