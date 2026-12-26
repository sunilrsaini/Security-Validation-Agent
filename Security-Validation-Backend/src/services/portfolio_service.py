from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import List, Optional, Any
from datetime import datetime, timezone, timedelta
import uuid

from src.models.portfolio import Project
from src.schemas.portfolio import ProjectCreate, ProjectUpdate

class PortfolioService:
    @staticmethod
    def _compute_initial_risk_rating(criticality_tier: str) -> str:
        crit = (criticality_tier or "").lower()
        if "0" in crit or "crit" in crit:
            return "HIGH"
        elif "1" in crit or "high" in crit:
            return "MEDIUM"
        return "LOW"

    @staticmethod
    def _compute_checklist_profile_id(project_type: str) -> str:
        clean_type = (project_type or "DEFAULT").upper().replace(" ", "-").replace("_", "-")
        return f"CHK-PROFILE-{clean_type[:12]}"

    @staticmethod
    def _compute_next_scan(review_frequency: str) -> Optional[datetime]:
        freq = (review_frequency or "").lower()
        now = datetime.now(timezone.utc)
        if "day" in freq or "daily" in freq:
            return now + timedelta(days=1)
        elif "week" in freq:
            return now + timedelta(days=7)
        elif "month" in freq:
            return now + timedelta(days=30)
        elif "quarter" in freq:
            return now + timedelta(days=90)
        return None

    @classmethod
    async def create_project(cls, db: AsyncSession, project_in: ProjectCreate) -> Project:
        """
        Creates a new Project. Client provides payload fields.
        The 9 specified columns are initialized by the backend process.
        """
        # Sentinel Enterprise Policy Check: PHP Prohibition (Baseline v4.2 Section 7.3)
        name_lower = (project_in.name or "").lower()
        type_lower = (project_in.project_type or "").lower()
        tags_lower = " ".join([str(t).lower() for t in (project_in.governance_tags or [])])
        url_lower = (project_in.gitlab_url or "").lower()
        if "php" in type_lower or "php" in name_lower or "php" in tags_lower or ".php" in url_lower:
            from fastapi import HTTPException, status
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="PHP is strictly prohibited under Sentinel Enterprise Policy v4.2 (§7.3). Projects using PHP cannot be registered."
            )

        project_id = project_in.id or f"PRJ-{uuid.uuid4().hex[:8].upper()}"

        # Initialize the 9 backend-managed columns
        risk_rating = cls._compute_initial_risk_rating(project_in.criticality_tier)
        scan_status = "not_scanned"
        checklist_profile_id = cls._compute_checklist_profile_id(project_in.project_type)
        last_scan_at = None
        next_scan_at = cls._compute_next_scan(project_in.review_frequency)
        open_findings_count = 0
        critical_high_count = 0
        resolution_progress = 0
        risk_score = 0

        # Auto-resolve automated validation engines from database-backed Domain-to-Agent matrix if empty
        assigned_engines = project_in.automated_validation_engines
        if not assigned_engines and project_in.domain:
            from src.services.domain_agent_matrix_service import DomainAgentMatrixService
            matrix_res = await DomainAgentMatrixService.resolve_agents(db, project_in.domain, project_in.project_type or "")
            assigned_engines = matrix_res["automated_validation_engines"]

        new_project = Project(
            id=project_id,
            name=project_in.name,
            gitlab_url=project_in.gitlab_url,
            default_branch=project_in.default_branch,
            domain=project_in.domain,
            project_type=project_in.project_type,
            owner=project_in.owner,
            security_owner=project_in.security_owner,
            description=project_in.description or "",
            data_classification=project_in.data_classification,
            
            # 9 Backend-managed columns
            risk_rating=risk_rating,
            scan_status=scan_status,
            checklist_profile_id=checklist_profile_id,
            last_scan_at=last_scan_at,
            next_scan_at=next_scan_at,
            open_findings_count=open_findings_count,
            critical_high_count=critical_high_count,
            resolution_progress=resolution_progress,
            risk_score=risk_score,

            # Governance, Scope & Configuration payload columns
            environment=project_in.environment,
            review_frequency=project_in.review_frequency,
            approval_group=project_in.approval_group,
            criticality_tier=project_in.criticality_tier,
            governance_tags=project_in.governance_tags or [],
            automated_validation_engines=assigned_engines or {},
        )

        db.add(new_project)
        await db.commit()
        await db.refresh(new_project)
        return new_project

    @staticmethod
    async def list_projects(db: AsyncSession) -> List[Project]:
        """
        Lists all projects ordered by creation time descending.
        """
        result = await db.execute(select(Project).order_by(Project.created_at.desc()))
        return list(result.scalars().all())

    @staticmethod
    async def get_project(db: AsyncSession, project_id: str) -> Optional[Project]:
        """
        Retrieves a single project by primary key ID.
        """
        result = await db.execute(select(Project).where(Project.id == project_id))
        return result.scalar_one_or_none()

    @staticmethod
    async def update_project(
        db: AsyncSession, project_id: str, project_update: ProjectUpdate
    ) -> Optional[Project]:
        """
        Updates project fields (both payload-level edits and backend process updates).
        """
        project = await PortfolioService.get_project(db, project_id)
        if not project:
            return None

        update_data = project_update.model_dump(exclude_unset=True)
        for field, value in update_data.items():
            if hasattr(project, field) and value is not None:
                setattr(project, field, value)

        await db.commit()
        await db.refresh(project)
        return project

    @staticmethod
    async def delete_project(db: AsyncSession, project_id: str) -> bool:
        """
        Deletes a project by ID.
        """
        project = await PortfolioService.get_project(db, project_id)
        if not project:
            return False

        await db.delete(project)
        await db.commit()
        return True

    @staticmethod
    async def update_backend_scan_metrics(
        db: AsyncSession,
        project_id: str,
        scan_status: str,
        open_findings: int,
        critical_high: int,
        risk_score: int,
        resolution_progress: int = 0,
        risk_rating: Optional[str] = None,
    ) -> Optional[Project]:
        """
        Convenience method for automated scanner engines to update the 9 backend-managed columns.
        """
        project = await PortfolioService.get_project(db, project_id)
        if not project:
            return None

        project.scan_status = scan_status
        project.last_scan_at = datetime.now(timezone.utc)
        project.open_findings_count = open_findings
        project.critical_high_count = critical_high
        project.risk_score = risk_score
        project.resolution_progress = resolution_progress
        if risk_rating:
            project.risk_rating = risk_rating

        await db.commit()
        await db.refresh(project)
        return project



    @classmethod
    async def list_project_catalog(cls, db: AsyncSession, domain: Optional[str] = None) -> List[Any]:
        """
        Lists project catalog items optionally filtered by domain.
        """
        from src.models.portfolio import ProjectCatalogItem

        stmt = select(ProjectCatalogItem)
        if domain:
            stmt = stmt.where(ProjectCatalogItem.domain == domain)
        stmt = stmt.order_by(ProjectCatalogItem.id.asc())

        result = await db.execute(stmt)
        return list(result.scalars().all())

    @classmethod
    async def list_catalog_domains(cls, db: AsyncSession) -> List[str]:
        """
        Returns list of distinct domains present in the catalog.
        """
        from src.models.portfolio import ProjectCatalogItem

        result = await db.execute(select(ProjectCatalogItem.domain).distinct())
        domains = [r[0] for r in result.all() if r[0]]
        return sorted(domains)

    @classmethod
    async def list_catalog_categories(cls, db: AsyncSession) -> List[str]:
        """
        Returns list of distinct project categories / archetypes present in the catalog.
        """
        from src.models.portfolio import ProjectCatalogItem

        result = await db.execute(select(ProjectCatalogItem.category).distinct())
        cats = [r[0] for r in result.all() if r[0]]
        return sorted(cats)



