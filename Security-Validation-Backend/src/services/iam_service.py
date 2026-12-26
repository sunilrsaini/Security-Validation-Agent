from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from sqlalchemy import or_, func
from src.models.iam import SystemUser
from src.schemas.iam import SystemUserCreate, SystemUserResponse
from src.core.auth import get_password_hash, verify_password, create_access_token
from datetime import timedelta
from src.config import settings
from fastapi import HTTPException, status
from typing import List, Optional
import secrets

MALE_AVATAR_URL = "https://images.unsplash.com/photo-1507003211169-0a1dd7228f2d?w=150&auto=format&fit=crop&q=80"

def to_user_response(u: SystemUser) -> SystemUserResponse:
    """Helper to convert a SystemUser model to the camelCase response schema."""
    user_avatar = getattr(u, 'avatar_url', None)
    if not user_avatar:
        uname = (u.username or "").lower()
        fullname = (u.name or "").lower()
        if uname == "lwcg2390" or "sunil" in fullname:
            user_avatar = MALE_AVATAR_URL

    return SystemUserResponse(
        id=u.id,
        username=u.username,
        name=u.name,
        email=u.email,
        role=u.role,
        roleTitle=u.role_title,
        department=u.department,
        status=u.status,
        mfaEnabled=u.mfa_enabled,
        apiTokensCount=u.api_tokens_count,
        lastActive=u.last_active,
        avatarUrl=user_avatar,
        createdAt=u.created_at,
    )

class IAMService:
    @staticmethod
    async def register_user(db: AsyncSession, user_in: SystemUserCreate) -> SystemUser:
        # Check duplicate email
        res_email = await db.execute(select(SystemUser).where(SystemUser.email == user_in.email))
        if res_email.scalars().first():
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Email is already registered")

        # Check duplicate username
        res_user = await db.execute(select(SystemUser).where(SystemUser.username == user_in.username.lower()))
        if res_user.scalars().first():
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Username '@{user_in.username}' is already in use")

        # Resolve role title default
        role_title = user_in.roleTitle
        if not role_title:
            if user_in.role == "service-account":
                role_title = "Automated Service Account"
            elif user_in.role == "security-admin":
                role_title = "SecOps Lead & Gate Approver"
            elif user_in.role == "auditor":
                role_title = "Principal Compliance Auditor"
            elif user_in.role == "system-admin":
                role_title = "Platform Owner / Infra Root"
            else:
                role_title = "AppSec Engineer"

        department = user_in.department.strip() if user_in.department else "Security Engineering"
        is_svc = user_in.role == "service-account"

        custom_id = user_in.id or f"USR-{secrets.randbelow(9000) + 1000}"

        hashed_password = get_password_hash(user_in.password)
        avatar = user_in.avatarUrl
        if not avatar and (user_in.username.lower() == "lwcg2390" or "sunil" in user_in.name.lower()):
            avatar = MALE_AVATAR_URL

        new_user = SystemUser(
            id=custom_id,
            username=user_in.username.lower(),
            email=user_in.email.lower(),
            hashed_password=hashed_password,
            name=user_in.name,
            role=user_in.role,
            role_title=role_title,
            department=department,
            avatar_url=avatar,
            status="ACTIVE",
            mfa_enabled=not is_svc,
            api_tokens_count=1 if is_svc else 0,
            last_active="Never (Invited)"
        )
        db.add(new_user)
        await db.commit()
        await db.refresh(new_user)
        return new_user

    @staticmethod
    async def authenticate_user(db: AsyncSession, username_or_email: str, password: str) -> dict:
        query_val = username_or_email.strip().lower()
        result = await db.execute(
            select(SystemUser).where(
                or_(
                    SystemUser.username == query_val,
                    SystemUser.email == query_val
                )
            )
        )
        user = result.scalars().first()

        if not user or not verify_password(password, user.hashed_password):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Incorrect username/email or password"
            )

        if user.status == "SUSPENDED":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access Denied: Account '{user.name}' is SUSPENDED. Contact your security administrator."
            )

        access_token_expires = timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
        access_token = create_access_token(
            data={"sub": user.id, "role": user.role, "username": user.username},
            expires_delta=access_token_expires
        )
        return {
            "access_token": access_token,
            "token_type": "bearer",
            "user": to_user_response(user)
        }

    @staticmethod
    async def list_users(
        db: AsyncSession,
        search: Optional[str] = None,
        role: Optional[str] = None,
        user_status: Optional[str] = None
    ) -> List[SystemUser]:
        query = select(SystemUser).order_by(SystemUser.created_at.desc())

        if role and role != "ALL":
            query = query.where(SystemUser.role == role)

        if user_status and user_status != "ALL":
            query = query.where(SystemUser.status == user_status)

        if search and search.strip():
            s = f"%{search.strip().lower()}%"
            query = query.where(
                or_(
                    func.lower(SystemUser.name).like(s),
                    func.lower(SystemUser.username).like(s),
                    func.lower(SystemUser.email).like(s),
                    func.lower(SystemUser.department).like(s),
                    func.lower(SystemUser.role_title).like(s),
                    func.lower(SystemUser.id).like(s),
                )
            )

        result = await db.execute(query)
        return list(result.scalars().all())

    @staticmethod
    async def get_user(db: AsyncSession, user_id: str) -> SystemUser:
        result = await db.execute(select(SystemUser).where(SystemUser.id == user_id))
        user = result.scalars().first()
        if not user:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"User '{user_id}' not found")
        return user

    @staticmethod
    async def toggle_status(db: AsyncSession, user_id: str) -> SystemUser:
        user = await IAMService.get_user(db, user_id)
        user.status = "SUSPENDED" if user.status == "ACTIVE" else "ACTIVE"
        await db.commit()
        await db.refresh(user)
        return user

    @staticmethod
    async def update_status(db: AsyncSession, user_id: str, new_status: str) -> SystemUser:
        user = await IAMService.get_user(db, user_id)
        if new_status not in ("ACTIVE", "SUSPENDED", "PROVISIONING"):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid status value")
        user.status = new_status
        await db.commit()
        await db.refresh(user)
        return user

    @staticmethod
    async def reset_password(db: AsyncSession, user_id: str, new_password: str) -> SystemUser:
        user = await IAMService.get_user(db, user_id)
        user.hashed_password = get_password_hash(new_password)
        await db.commit()
        await db.refresh(user)
        return user

    @staticmethod
    async def generate_api_token(db: AsyncSession, user_id: str) -> dict:
        user = await IAMService.get_user(db, user_id)
        user.api_tokens_count += 1
        await db.commit()
        await db.refresh(user)
        generated_token = f"snt_sec_{secrets.token_hex(20)}"
        return {
            "userId": user.id,
            "apiTokensCount": user.api_tokens_count,
            "token": generated_token,
            "message": f"Scoped API token generated for {user.name}."
        }

    @staticmethod
    async def reset_mfa(db: AsyncSession, user_id: str) -> dict:
        user = await IAMService.get_user(db, user_id)
        return {
            "userId": user.id,
            "email": user.email,
            "status": "DISPATCHED",
            "message": f"MFA challenge reset link dispatched to {user.email}."
        }

    @staticmethod
    async def get_metrics(db: AsyncSession) -> dict:
        result = await db.execute(select(SystemUser))
        all_users = list(result.scalars().all())

        total = len(all_users)
        active = sum(1 for u in all_users if u.status == "ACTIVE")
        service_accounts = sum(1 for u in all_users if u.role == "service-account")
        human_users = [u for u in all_users if u.role != "service-account"]
        mfa_count = sum(1 for u in human_users if u.mfa_enabled)
        mfa_pct = round((mfa_count / len(human_users)) * 100) if human_users else 100

        return {
            "totalIdentities": total,
            "activeCount": active,
            "mfaEnforcementPct": mfa_pct,
            "serviceAccountCount": service_accounts
        }

    @staticmethod
    async def seed_initial_users(db: AsyncSession) -> int:
        """Seed the 7 standard system identities from the frontend if not already present."""
        initial_users_data = [
            {
                "id": "USR-SYS-001",
                "username": "admin",
                "password": "admin123",
                "name": "Alexander Voss",
                "email": "alexander.voss@sentinel.infra",
                "role": "system-admin",
                "role_title": "Platform Owner / Infra Root",
                "status": "ACTIVE",
                "mfa_enabled": True,
                "last_active": "Just now",
                "api_tokens_count": 3,
                "department": "Cloud Platform Engineering",
            },
            {
                "id": "USR-SEC-002",
                "username": "secops",
                "password": "secops123",
                "name": "Elena Vance",
                "email": "elena.vance@sentinel.secops",
                "role": "security-admin",
                "role_title": "SecOps Lead & Gate Approver",
                "status": "ACTIVE",
                "mfa_enabled": True,
                "last_active": "8m ago",
                "api_tokens_count": 2,
                "department": "Global Security Operations",
            },
            {
                "id": "USR-ENG-003",
                "username": "developer",
                "password": "dev123",
                "name": "Samantha Kim",
                "email": "samantha.kim@sentinel.appsec",
                "role": "security-user",
                "role_title": "Lead AppSec Engineer",
                "status": "ACTIVE",
                "mfa_enabled": True,
                "last_active": "22m ago",
                "api_tokens_count": 1,
                "department": "Product Security",
            },
            {
                "id": "USR-ENG-004",
                "username": "marcus.stone",
                "password": "stone123",
                "name": "Marcus Stone",
                "email": "marcus.stone@sentinel.solutions",
                "role": "security-user",
                "role_title": "Staff Solutions Architect",
                "status": "ACTIVE",
                "mfa_enabled": True,
                "last_active": "1h ago",
                "api_tokens_count": 2,
                "department": "Core Banking Engineering",
            },
            {
                "id": "USR-AUD-005",
                "username": "auditor",
                "password": "audit123",
                "name": "Tyler Chen",
                "email": "tyler.chen@sentinel.grc",
                "role": "auditor",
                "role_title": "Principal Compliance Auditor",
                "status": "ACTIVE",
                "mfa_enabled": True,
                "last_active": "3h ago",
                "api_tokens_count": 0,
                "department": "Risk & Governance (GRC)",
            },
            {
                "id": "SVC-CI-006",
                "username": "ci-runner",
                "password": "token-ci-9941",
                "name": "GitHub Actions Orchestrator",
                "email": "ci-runner@bot.sentinel.internal",
                "role": "service-account",
                "role_title": "CI/CD Pipeline Service Account",
                "status": "ACTIVE",
                "mfa_enabled": False,
                "last_active": "1m ago",
                "api_tokens_count": 4,
                "department": "Automated CI/CD Workflows",
            },
            {
                "id": "SVC-ING-007",
                "username": "waf-hook",
                "password": "token-waf-4112",
                "name": "Cloudflare Zero-Trust Ingress Hook",
                "email": "waf-hook@bot.sentinel.internal",
                "role": "service-account",
                "role_title": "Ingress Telemetry & Quarantine Hook",
                "status": "ACTIVE",
                "mfa_enabled": False,
                "last_active": "4m ago",
                "api_tokens_count": 1,
                "department": "Edge Infrastructure",
            },
            {
                "id": "USR-SEC-008",
                "username": "lwcg2390",
                "password": "password123",
                "name": "Sunil Saini",
                "email": "sunil.saini@sentinel.local",
                "role": "security-user",
                "role_title": "Security Specialist",
                "status": "ACTIVE",
                "mfa_enabled": True,
                "last_active": "Just now",
                "api_tokens_count": 2,
                "department": "Security Operations",
                "avatar_url": MALE_AVATAR_URL,
            },
        ]

        seeded_count = 0
        for item in initial_users_data:
            existing = await db.execute(
                select(SystemUser).where(
                    or_(
                        SystemUser.id == item["id"],
                        SystemUser.username == item["username"]
                    )
                )
            )
            existing_user = existing.scalars().first()
            if not existing_user:
                user = SystemUser(
                    id=item["id"],
                    username=item["username"],
                    email=item["email"],
                    hashed_password=get_password_hash(item["password"]),
                    name=item["name"],
                    role=item["role"],
                    role_title=item["role_title"],
                    department=item["department"],
                    status=item["status"],
                    mfa_enabled=item["mfa_enabled"],
                    last_active=item["last_active"],
                    api_tokens_count=item["api_tokens_count"],
                    avatar_url=item.get("avatar_url"),
                )
                db.add(user)
                seeded_count += 1
            else:
                # Update existing user if avatar_url is missing or needs male profile picture
                if "avatar_url" in item and item["avatar_url"]:
                    existing_user.avatar_url = item["avatar_url"]
                    existing_user.name = item["name"]
                    existing_user.role_title = item["role_title"]
                    seeded_count += 1

        if seeded_count > 0:
            await db.commit()

        return seeded_count

    @staticmethod
    async def delete_user(db: AsyncSession, user_id: str) -> dict:
        user = await IAMService.get_user(db, user_id)
        await db.delete(user)
        await db.commit()
        return {"message": f"User '{user_id}' deleted successfully.", "userId": user_id}

    @staticmethod
    def get_rbac_matrix() -> list[dict]:
        return [
            # Dashboards & Spatial Telemetry
            {
                "name": "Platform Admin View",
                "code": "view:dashboard.platform_root",
                "scopeGroup": "Dashboards & Spatial Telemetry",
                "systemAdmin": "FULL",
                "securityAdmin": "NONE",
                "securityUser": "NONE",
                "auditorUser": "NONE",
                "actionTags": ["VIEW", "EXECUTE", "EXPORT"],
            },
            {
                "name": "Global SecOps View",
                "code": "view:dashboard.secops_global",
                "scopeGroup": "Dashboards & Spatial Telemetry",
                "systemAdmin": "FULL",
                "securityAdmin": "FULL",
                "securityUser": "READ",
                "auditorUser": "NONE",
                "actionTags": ["VIEW", "EXPORT"],
            },
            {
                "name": "Assigned Projects View",
                "code": "view:dashboard.projects_assigned",
                "scopeGroup": "Dashboards & Spatial Telemetry",
                "systemAdmin": "ALL",
                "securityAdmin": "ALL",
                "securityUser": "ASSIGNED",
                "auditorUser": "READ-ONLY",
                "actionTags": ["VIEW"],
            },
            {
                "name": "Restricted Read-only View",
                "code": "view:dashboard.auditor_summary",
                "scopeGroup": "Dashboards & Spatial Telemetry",
                "systemAdmin": "YES",
                "securityAdmin": "YES",
                "securityUser": "YES",
                "auditorUser": "PRIMARY",
                "actionTags": ["VIEW", "EXPORT"],
            },

            # Projects & Target Portfolio
            {
                "name": "Create / Archive Projects",
                "code": "act:project.lifecycle_mgmt",
                "scopeGroup": "Projects & Target Portfolio",
                "systemAdmin": "FULL",
                "securityAdmin": "FULL",
                "securityUser": "FULL",
                "auditorUser": "NONE",
                "actionTags": ["CREATE", "EDIT", "DELETE"],
            },
            {
                "name": "Manage Modules, Project Types & Checklists",
                "code": "catalog:governance.manage_standards",
                "scopeGroup": "Projects & Target Portfolio",
                "systemAdmin": "FULL",
                "securityAdmin": "FULL",
                "securityUser": "READ",
                "auditorUser": "READ",
                "actionTags": ["CREATE", "EDIT", "DELETE", "VIEW"],
            },
            {
                "name": "Assign Members & Teams",
                "code": "act:project.membership",
                "scopeGroup": "Projects & Target Portfolio",
                "systemAdmin": "FULL",
                "securityAdmin": "FULL",
                "securityUser": "NONE",
                "auditorUser": "NONE",
                "actionTags": ["EDIT"],
            },
            {
                "name": "Scope Filtering (View All vs Assigned)",
                "code": "scope:project.boundary_filter",
                "scopeGroup": "Projects & Target Portfolio",
                "systemAdmin": "UNRESTRICTED",
                "securityAdmin": "UNRESTRICTED",
                "securityUser": "ASSIGNED ONLY",
                "auditorUser": "ASSIGNED ONLY",
                "actionTags": ["VIEW"],
            },

            # Scan Operations & Attack Engines
            {
                "name": "Configure Scans & Discovery Profiles",
                "code": "scan:engine.config_profile",
                "scopeGroup": "Scan Operations & Attack Engines",
                "systemAdmin": "FULL",
                "securityAdmin": "FULL",
                "securityUser": "READ",
                "auditorUser": "NONE",
                "actionTags": ["CREATE", "EDIT"],
            },
            {
                "name": "Execute / Run Scans",
                "code": "scan:engine.trigger_job",
                "scopeGroup": "Scan Operations & Attack Engines",
                "systemAdmin": "FULL",
                "securityAdmin": "FULL",
                "securityUser": "EXECUTE",
                "auditorUser": "NONE",
                "actionTags": ["EXECUTE"],
            },
            {
                "name": "Cancel / Rerun Scans",
                "code": "scan:engine.lifecycle_abort",
                "scopeGroup": "Scan Operations & Attack Engines",
                "systemAdmin": "FULL",
                "securityAdmin": "FULL",
                "securityUser": "NONE",
                "auditorUser": "NONE",
                "actionTags": ["DELETE", "EXECUTE"],
            },
            {
                "name": "Compare Scans (Differential Diff)",
                "code": "scan:analytics.diff_matrix",
                "scopeGroup": "Scan Operations & Attack Engines",
                "systemAdmin": "FULL",
                "securityAdmin": "FULL",
                "securityUser": "READ",
                "auditorUser": "READ",
                "actionTags": ["VIEW"],
            },

            # Findings Workspace & Vulnerability Triage
            {
                "name": "View All Findings",
                "code": "vuln:finding.read_all",
                "scopeGroup": "Findings Workspace & Vulnerability Triage",
                "systemAdmin": "FULL",
                "securityAdmin": "FULL",
                "securityUser": "ASSIGNED",
                "auditorUser": "ASSIGNED",
                "actionTags": ["VIEW"],
            },
            {
                "name": "Triage Findings (Status, Severity Override)",
                "code": "vuln:finding.triage_mutation",
                "scopeGroup": "Findings Workspace & Vulnerability Triage",
                "systemAdmin": "FULL",
                "securityAdmin": "FULL",
                "securityUser": "ASSIGNED",
                "auditorUser": "NONE",
                "actionTags": ["EDIT"],
            },
            {
                "name": "Accept Risk / Suppress Findings",
                "code": "vuln:risk.exception_suppress",
                "scopeGroup": "Findings Workspace & Vulnerability Triage",
                "systemAdmin": "NONE",
                "securityAdmin": "FULL",
                "securityUser": "NONE",
                "auditorUser": "NONE",
                "actionTags": ["APPROVE", "EDIT"],
            },

            # Reports & Compliance Decision Gate
            {
                "name": "Decision Gate / Approve / Reject",
                "code": "report:gate.approval_lock",
                "scopeGroup": "Reports & Compliance Decision Gate",
                "systemAdmin": "NONE",
                "securityAdmin": "FULL",
                "securityUser": "NONE",
                "auditorUser": "NONE",
                "actionTags": ["APPROVE", "REJECT"],
            },
            {
                "name": "Share Approved Reports",
                "code": "report:publish.external_share",
                "scopeGroup": "Reports & Compliance Decision Gate",
                "systemAdmin": "FULL",
                "securityAdmin": "FULL",
                "securityUser": "READ",
                "auditorUser": "READ",
                "actionTags": ["EXPORT", "VIEW"],
            },

            # Administration & Audit Governance
            {
                "name": "Manage Users (Invite, Suspend, MFA)",
                "code": "admin:identity.directory_ops",
                "scopeGroup": "Administration & Audit Governance",
                "systemAdmin": "FULL",
                "securityAdmin": "READ",
                "securityUser": "NONE",
                "auditorUser": "NONE",
                "actionTags": ["CREATE", "EDIT", "DELETE"],
            },
            {
                "name": "Manage Roles & RBAC Matrix",
                "code": "admin:rbac.entitlement_write",
                "scopeGroup": "Administration & Audit Governance",
                "systemAdmin": "FULL",
                "securityAdmin": "NONE",
                "securityUser": "NONE",
                "auditorUser": "NONE",
                "actionTags": ["EDIT", "APPROVE"],
            },
            {
                "name": "View Audit Logs & Cryptographic Ledgers",
                "code": "audit:ledger.tail_records",
                "scopeGroup": "Administration & Audit Governance",
                "systemAdmin": "FULL",
                "securityAdmin": "FULL",
                "securityUser": "NONE",
                "auditorUser": "READ",
                "actionTags": ["VIEW", "EXPORT"],
            },
        ]
