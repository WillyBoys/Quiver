"""Read queries on the graph, shared by the API and the agents' MCP tools.

Callers pass the engagement id; nothing here decides which engagement a caller may read.
"""

import uuid

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from quiver.core.models import Entity, EntityStatus, ScopeStatus


async def query_entities(
    db: AsyncSession,
    engagement_id: uuid.UUID,
    *,
    type: str | None = None,
    scope_status: ScopeStatus | None = None,
    status: EntityStatus | None = None,
    q: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> tuple[int, list[Entity]]:
    """Entities of one engagement, filtered, ordered by type and key. `q` is a literal,
    case-insensitive substring of the key. Returns (total matching, the requested page)."""
    where = [Entity.engagement_id == engagement_id]
    if type:
        where.append(Entity.type == type)
    if scope_status:
        where.append(Entity.scope_status == scope_status)
    if status:
        where.append(Entity.status == status)
    if q:
        where.append(Entity.key.icontains(q, autoescape=True))
    total = await db.scalar(select(func.count(Entity.id)).where(*where))
    rows = await db.scalars(
        select(Entity).where(*where).order_by(Entity.type, Entity.key).limit(limit).offset(offset)
    )
    return total or 0, list(rows)
