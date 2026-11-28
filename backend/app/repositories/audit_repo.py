"""
Database repository for recording security and administrative audit logs.
"""

from typing import Any, Dict, Optional
import uuid
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit_log import AuditLog


async def record_audit_log(
    session: AsyncSession,
    action: str,
    target_type: str,
    user_id: Optional[uuid.UUID] = None,
    target_id: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
) -> AuditLog:
    """
    Stage and flush an audit trail entry inside the caller's active transaction.

    Note: Intentionally calls `flush()` instead of `commit()` so the caller owns
    the transaction boundary and can commit or roll back the business mutation
    and its audit entry atomically.
    """
    entry = AuditLog(
        user_id=user_id,
        action=action,
        target_type=target_type,
        target_id=target_id,
        details=details or {},
    )
    session.add(entry)
    await session.flush()
    return entry
