from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from typing import List, Optional

from src.database import get_db
from src.schemas.portfolio import ProjectCreate, ProjectUpdate, ProjectResponse
from src.schemas.git import ProjectCloneRequest, GitCloneResponse
from src.services.portfolio_service import PortfolioService
from src.services.git_clone_service import GitCloneService

router = APIRouter()

@router.post("/", response_model=ProjectResponse, status_code=status.HTTP_201_CREATED)
async def create_project(project_in: ProjectCreate, db: AsyncSession = Depends(get_db)):
    """
    Onboard/Create a new project target in the Sentinel Security Fleet Registry.
    Client supplies payload fields; the 9 backend columns (risk_rating, scan_status,
    checklist_profile_id, findings counts, risk score, etc.) are initialized/updated
    by backend process logic.
    """
    new_project = await PortfolioService.create_project(db, project_in)
    return new_project


@router.get("/catalog", status_code=status.HTTP_200_OK)
async def get_project_catalog(domain: Optional[str] = None, db: AsyncSession = Depends(get_db)):
    """
    Returns the canonical 90 Project Catalog & Domain reference standards,
    optionally filtered by domain.
    """
    items = await PortfolioService.list_project_catalog(db, domain=domain)
    return [
        {
            "id": it.id,
            "name": it.name,
            "domain": it.domain,
            "category": it.category,
            "standard_security_framework": it.standard_security_framework,
        }
        for it in items
    ]

@router.get("/catalog/domains", status_code=status.HTTP_200_OK)
async def get_catalog_domains(db: AsyncSession = Depends(get_db)):
    """
    Returns the 9 distinct industry domains from the master project catalog.
    """
    domains = await PortfolioService.list_catalog_domains(db)
    return {"domains": domains}

@router.get("/catalog/categories", status_code=status.HTTP_200_OK)
async def get_catalog_categories(db: AsyncSession = Depends(get_db)):
    """
    Returns distinct project categories/types from the master project catalog.
    """
    categories = await PortfolioService.list_catalog_categories(db)
    return {"categories": categories}


@router.get("/catalog/domain-agent-matrix", status_code=status.HTTP_200_OK)
async def get_domain_agent_matrix(
    domain: Optional[str] = None,
    category: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
):
    """
    Returns the comprehensive 9-Domain to Agent Mapping Matrix directly from PostgreSQL
    and resolves recommended mandatory vs optional agent blades for a given domain/category.
    """
    from src.services.domain_agent_matrix_service import DomainAgentMatrixService

    matrix = await DomainAgentMatrixService.get_matrix_from_db(db)
    if domain:
        recommendation = await DomainAgentMatrixService.resolve_agents(db, domain, category or "")
        return {
            "matrix": matrix,
            "recommendation": recommendation,
        }

    return {"matrix": matrix}

@router.get("/", response_model=List[ProjectResponse])
async def list_projects(db: AsyncSession = Depends(get_db)):

    """
    List all onboarded projects in the portfolio with complete metadata
    and backend scanning metrics.
    """
    projects = await PortfolioService.list_projects(db)
    return projects


@router.get("/{project_id}", response_model=ProjectResponse)
async def get_project(project_id: str, db: AsyncSession = Depends(get_db)):
    """
    Get detailed information about a specific project by ID.
    """
    project = await PortfolioService.get_project(db, project_id)
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Project with ID '{project_id}' not found.",
        )
    return project

@router.put("/{project_id}", response_model=ProjectResponse)
async def update_project(
    project_id: str, project_update: ProjectUpdate, db: AsyncSession = Depends(get_db)
):
    """
    Update project configuration or backend process values.
    """
    updated = await PortfolioService.update_project(db, project_id, project_update)
    if not updated:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Project with ID '{project_id}' not found.",
        )
    return updated

@router.delete("/{project_id}", status_code=status.HTTP_200_OK)
async def delete_project(project_id: str, db: AsyncSession = Depends(get_db)):
    """
    Remove a project from the fleet registry.
    """
    success = await PortfolioService.delete_project(db, project_id)
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Project with ID '{project_id}' not found.",
        )
    return {"status": "success", "message": f"Project '{project_id}' successfully removed."}
 
@router.post("/{project_id}/clone", response_model=GitCloneResponse, status_code=status.HTTP_200_OK)
async def clone_project(
    project_id: str,
    payload: Optional[ProjectCloneRequest] = None,
    db: AsyncSession = Depends(get_db),
):
    """
    Clone an onboarded project repository using its configured gitlab_url and default_branch.
    Optionally accepts branch_override, depth, token, and clean_existing parameters.
    """
    branch_override = payload.branch_override if payload else None
    depth = payload.depth if payload and payload.depth is not None else 1
    token = payload.token if payload else None
    clean_existing = payload.clean_existing if payload else False

    result = await GitCloneService.clone_project_by_id(
        db=db,
        project_id=project_id,
        branch_override=branch_override,
        depth=depth,
        token=token,
        clean_existing=clean_existing,
    )
    if not result.success:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=result.error or result.message,
        )
    return result

