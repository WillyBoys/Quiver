"""Agent runs (Blueprint §5.2, §7): one agent session the worker starts through the bridge.

The operator asks for a run with a task (step 14); later the phase state machine (step 16)
starts them as part of a playbook run. The model's text (`result`, event payloads) is shaped by
target content and is therefore untrusted data.
"""

import uuid
from datetime import datetime
from decimal import Decimal
from enum import StrEnum

from sqlalchemy import DateTime, ForeignKey, Integer, Numeric, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from quiver.core.models.base import Base, IdMixin, OwnedMixin
from quiver.core.models.engagement import _enum


class AgentRunStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


FINAL_AGENT_RUN_STATUSES = frozenset(
    {AgentRunStatus.COMPLETED, AgentRunStatus.FAILED, AgentRunStatus.CANCELLED}
)


class AgentRun(IdMixin, OwnedMixin, Base):
    __tablename__ = "agent_runs"

    engagement_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("engagements.id"), index=True)
    # The playbook run this agent works within (step 16); None for operator-requested runs.
    run_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("runs.id"), index=True)
    role: Mapped[str] = mapped_column(String(50))
    task: Mapped[str] = mapped_column(Text)  # operator-written
    status: Mapped[AgentRunStatus] = mapped_column(
        _enum(AgentRunStatus, "agent_run_status"), default=AgentRunStatus.QUEUED, index=True
    )
    model: Mapped[str] = mapped_column(String(100))
    session_id: Mapped[str | None] = mapped_column(String(100))
    num_turns: Mapped[int | None] = mapped_column(Integer)
    usage: Mapped[dict] = mapped_column(JSONB, default=dict)
    cost_usd: Mapped[Decimal | None] = mapped_column(Numeric(12, 6))
    result: Mapped[str] = mapped_column(Text, default="", server_default="")  # untrusted
    error: Mapped[str] = mapped_column(Text, default="", server_default="")
    requested_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cancel_requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
