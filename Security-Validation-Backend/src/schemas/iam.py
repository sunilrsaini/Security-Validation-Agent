from pydantic import BaseModel, EmailStr, Field
from typing import Optional, Literal
from datetime import datetime

UserRole = Literal[
    "system-admin",
    "security-admin",
    "security-user",
    "auditor",
    "service-account"
]

UserStatus = Literal["ACTIVE", "SUSPENDED", "PROVISIONING"]

class SystemUserBase(BaseModel):
    username: str
    name: str
    email: EmailStr
    role: str = "security-user"
    roleTitle: Optional[str] = "AppSec Engineer"
    department: Optional[str] = "Security Engineering"
    status: str = "ACTIVE"
    mfaEnabled: bool = True
    apiTokensCount: int = 0
    lastActive: Optional[str] = "Just now"
    avatarUrl: Optional[str] = None

class SystemUserCreate(BaseModel):
    id: Optional[str] = None
    username: str
    name: str
    email: EmailStr
    password: str
    role: str = "security-user"
    roleTitle: Optional[str] = None
    department: Optional[str] = None
    avatarUrl: Optional[str] = None

class SystemUserUpdate(BaseModel):
    name: Optional[str] = None
    role: Optional[str] = None
    roleTitle: Optional[str] = None
    department: Optional[str] = None
    status: Optional[str] = None
    mfaEnabled: Optional[bool] = None
    avatarUrl: Optional[str] = None

class PasswordResetRequest(BaseModel):
    newPassword: str = Field(..., min_length=4)

class StatusUpdateRequest(BaseModel):
    status: str # ACTIVE or SUSPENDED

class SystemUserResponse(BaseModel):
    id: str
    username: str
    name: str
    email: str
    role: str
    roleTitle: str
    department: str
    status: str
    mfaEnabled: bool
    apiTokensCount: int
    lastActive: str
    avatarUrl: Optional[str] = None
    createdAt: Optional[datetime] = None

    class Config:
        from_attributes = True

class UserMetricsResponse(BaseModel):
    totalIdentities: int
    activeCount: int
    mfaEnforcementPct: int
    serviceAccountCount: int

class RbacCapabilityResponse(BaseModel):
    name: str
    code: str
    scopeGroup: str
    systemAdmin: str
    securityAdmin: str
    securityUser: str
    auditorUser: str
    actionTags: list[str]

class Token(BaseModel):
    access_token: str
    token_type: str
    user: Optional[SystemUserResponse] = None

# Backward compatibility aliases
UserBase = SystemUserBase
UserCreate = SystemUserCreate
UserResponse = SystemUserResponse
