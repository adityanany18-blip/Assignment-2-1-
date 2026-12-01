"""
Security Audit Service for non-repudiation, tamper tracing, and access auditing.
Includes CSV export functionality for compliance and incident inspection.
"""
import csv
import io
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session
from sqlalchemy import desc
from database.models import AuditLogModel


class AuditService:
    """
    Service responsible for recording and querying all security-relevant actions.
    Every authorization check, upload, download, role change, and access denial is tracked.
    """

    def __init__(self, db: Session):
        self.db = db

    def log(
        self,
        action: str,
        username: str,
        status: str,  # 'ALLOWED' or 'DENIED'
        user_id: Optional[int] = None,
        resource_type: Optional[str] = None,
        resource_id: Optional[str] = None,
        ip_address: Optional[str] = None,
        details: Optional[str] = None,
    ) -> AuditLogModel:
        log_entry = AuditLogModel(
            timestamp=datetime.now(timezone.utc),
            user_id=user_id,
            username=username or "anonymous",
            action=action.upper(),
            resource_type=resource_type,
            resource_id=str(resource_id) if resource_id else None,
            ip_address=ip_address or "127.0.0.1",
            status=status.upper(),
            details=details,
        )
        self.db.add(log_entry)
        self.db.commit()
        self.db.refresh(log_entry)
        return log_entry

    def get_logs(
        self,
        limit: int = 150,
        offset: int = 0,
        user_filter: Optional[str] = None,
        action_filter: Optional[str] = None,
        status_filter: Optional[str] = None,
    ) -> List[AuditLogModel]:
        query = self.db.query(AuditLogModel)

        if user_filter:
            query = query.filter(AuditLogModel.username.ilike(f"%{user_filter}%"))
        if action_filter:
            query = query.filter(AuditLogModel.action.ilike(f"%{action_filter}%"))
        if status_filter:
            query = query.filter(AuditLogModel.status == status_filter.upper())

        return query.order_by(desc(AuditLogModel.timestamp)).offset(offset).limit(limit).all()

    def export_csv(
        self,
        user_filter: Optional[str] = None,
        action_filter: Optional[str] = None,
        status_filter: Optional[str] = None,
    ) -> str:
        logs = self.get_logs(
            limit=1000,
            user_filter=user_filter,
            action_filter=action_filter,
            status_filter=status_filter,
        )
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["ID", "Timestamp (UTC)", "User ID", "Username", "Action", "Status", "Resource Type", "Resource ID", "Client IP", "Details"])

        for l in logs:
            writer.writerow([
                l.id,
                l.timestamp.isoformat(),
                l.user_id or "",
                l.username,
                l.action,
                l.status,
                l.resource_type or "",
                l.resource_id or "",
                l.ip_address or "",
                l.details or "",
            ])

        return output.getvalue()

    def get_stats(self) -> Dict[str, Any]:
        total = self.db.query(AuditLogModel).count()
        allowed = self.db.query(AuditLogModel).filter(AuditLogModel.status == "ALLOWED").count()
        denied = self.db.query(AuditLogModel).filter(AuditLogModel.status == "DENIED").count()

        recent_denied = (
            self.db.query(AuditLogModel)
            .filter(AuditLogModel.status == "DENIED")
            .order_by(desc(AuditLogModel.timestamp))
            .limit(5)
            .all()
        )

        return {
            "total_events": total,
            "allowed_events": allowed,
            "denied_events": denied,
            "recent_denied": recent_denied,
        }
