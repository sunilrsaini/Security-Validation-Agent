from sqlalchemy import Column, String, Boolean, Integer, DateTime
from src.database import Base
import uuid
from datetime import datetime, timezone

def generate_uuid():
    return str(uuid.uuid4())

class SystemUser(Base):
    """
    SQLAlchemy Model representing a User in the Sentinel IAM Directory.
    Directly mirrors the frontend SystemUser specification.
    """
    __tablename__ = "users"

    id = Column(String, primary_key=True, default=generate_uuid)
    username = Column(String, unique=True, index=True, nullable=False)
    email = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    
    name = Column(String, nullable=False)
    # Roles: 'system-admin', 'security-admin', 'security-user', 'auditor', 'service-account'
    role = Column(String, default="security-user", nullable=False)
    role_title = Column(String, default="AppSec Engineer")
    department = Column(String, default="Security Engineering")
    avatar_url = Column(String, nullable=True)
    
    # Status: 'ACTIVE', 'SUSPENDED', 'PROVISIONING'
    status = Column(String, default="ACTIVE", nullable=False)
    mfa_enabled = Column(Boolean, default=True)
    last_active = Column(String, default="Just now")
    api_tokens_count = Column(Integer, default=0)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    @property
    def is_active(self) -> bool:
        return self.status == "ACTIVE"

    @property
    def full_name(self) -> str:
        return self.name


class SystemAuditEvent(Base):
    """
    SQLAlchemy Model representing a System Audit Event.
    """
    __tablename__ = "system_audit_events"

    id = Column(String, primary_key=True)
    timestamp = Column(String, nullable=False)
    actor = Column(String, nullable=False)
    action = Column(String, nullable=False)
    target = Column(String, nullable=False)
    status = Column(String, default="SUCCESS")
    ip_address = Column(String, nullable=True)
    digest = Column(String, nullable=True)
    project_id = Column(String, index=True, nullable=True)
    project_name = Column(String, nullable=True)
    category = Column(String, index=True, default="SECURITY_SCAN")

