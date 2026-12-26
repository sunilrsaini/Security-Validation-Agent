"""
Enterprise Domain and Project Type to Security Agent Mapping Service.
Maintains and resolves the 9-domain agent matrix strictly from the PostgreSQL database.
"""

from typing import Dict, List, Any, Optional
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from src.models.portfolio import DomainAgentMapping
from src.database import AsyncSessionLocal


class DomainAgentMatrixService:
    @staticmethod
    async def get_matrix_from_db(db: AsyncSession) -> Dict[str, Any]:
        """
        Fetches the complete active domain to agent matrix directly from PostgreSQL.
        Table: domain_agent_mappings
        """
        result = await db.execute(
            select(DomainAgentMapping).where(DomainAgentMapping.is_active == True)
        )
        rows = list(result.scalars().all())

        matrix_dict: Dict[str, Any] = {}
        for r in rows:
            matrix_dict[r.domain] = {
                "mandatory": r.mandatory_agents or [],
                "optional_by_category": r.optional_by_category or {},
                "default_optional": r.default_optional or [],
                "description": r.description or "",
            }

        return matrix_dict

    @staticmethod
    async def resolve_agents(db: AsyncSession, domain: str, category: str = "") -> Dict[str, Any]:
        """
        Resolves mandatory, optional, and recommended security blades for a given project domain
        and category using the PostgreSQL database.
        """
        matrix = await DomainAgentMatrixService.get_matrix_from_db(db)
        clean_domain = str(domain).strip()
        
        # Match domain from database, or fallback to first available active domain
        config = matrix.get(clean_domain)
        if not config:
            # Fallback to Software Applications if available in DB, or first active DB record
            config = matrix.get("Software Applications") or (next(iter(matrix.values())) if matrix else {
                "mandatory": ["SAST", "SCA", "SECRETS"],
                "optional_by_category": {},
                "default_optional": ["DAST"],
            })

        mandatory: List[str] = list(config.get("mandatory", ["SAST", "SCA", "SECRETS"]))
        clean_cat = str(category).strip()

        optional: List[str] = list(
            config.get("optional_by_category", {}).get(clean_cat, config.get("default_optional", []))
        )

        all_armed = sorted(list(set(mandatory + optional)))

        all_workers = [
            "sast",
            "sca",
            "dast",
            "secrets",
            "iac",
            "ai_security",
            "privacy",
            "container",
            "api_contract",
        ]

        toggle_map = {
            w: (w.upper() in mandatory or w.upper() in optional)
            for w in all_workers
        }

        return {
            "domain": clean_domain,
            "category": clean_cat,
            "mandatory_agents": mandatory,
            "optional_agents": optional,
            "recommended_engines": all_armed,
            "automated_validation_engines": toggle_map,
        }

    @staticmethod
    async def update_domain_mapping(
        db: AsyncSession,
        domain: str,
        mandatory_agents: Optional[List[str]] = None,
        optional_by_category: Optional[Dict[str, List[str]]] = None,
        default_optional: Optional[List[str]] = None,
        description: Optional[str] = None,
        is_active: Optional[bool] = None,
    ) -> Optional[DomainAgentMapping]:
        """
        Updates an existing domain agent mapping in PostgreSQL.
        """
        result = await db.execute(
            select(DomainAgentMapping).where(DomainAgentMapping.domain == domain)
        )
        record = result.scalars().first()
        if not record:
            return None

        if mandatory_agents is not None:
            record.mandatory_agents = mandatory_agents
        if optional_by_category is not None:
            record.optional_by_category = optional_by_category
        if default_optional is not None:
            record.default_optional = default_optional
        if description is not None:
            record.description = description
        if is_active is not None:
            record.is_active = is_active

        await db.commit()
        await db.refresh(record)
        return record
