from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.ext.asyncio import AsyncSession
from typing import List, Optional

from src.database import get_db
from src.schemas.iam import (
    SystemUserCreate,
    SystemUserResponse,
    UserMetricsResponse,
    PasswordResetRequest,
    StatusUpdateRequest,
    RbacCapabilityResponse
)
from src.services.iam_service import IAMService, to_user_response

router = APIRouter()

@router.get("/", response_model=List[SystemUserResponse])
async def list_users(
    search: Optional[str] = Query(None, description="Search query for name, email, department, ID, or username"),
    role: Optional[str] = Query(None, description="Filter by role (ALL, system-admin, security-admin, etc.)"),
    status: Optional[str] = Query(None, description="Filter by status (ALL, ACTIVE, SUSPENDED)"),
    db: AsyncSession = Depends(get_db)
):
    """
    List all identities/users in the Sentinel Directory matching optional search and filter criteria.
    """
    users = await IAMService.list_users(db, search=search, role=role, user_status=status)
    return [to_user_response(u) for u in users]

@router.post("/", response_model=SystemUserResponse, status_code=status.HTTP_201_CREATED)
async def provision_user(
    user_in: SystemUserCreate,
    db: AsyncSession = Depends(get_db)
):
    """
    Provision a new human user or automated service account.
    """
    new_user = await IAMService.register_user(db, user_in)
    return to_user_response(new_user)

@router.get("/metrics", response_model=UserMetricsResponse)
async def get_user_metrics(db: AsyncSession = Depends(get_db)):
    """
    Get aggregated directory metrics (Total identities, Active count, MFA %, Service Account count).
    """
    return await IAMService.get_metrics(db)

@router.post("/seed", status_code=status.HTTP_200_OK)
async def seed_users(db: AsyncSession = Depends(get_db)):
    """
    Seed the standard 7 Sentinel platform users/service accounts into the directory if not present.
    """
    seeded = await IAMService.seed_initial_users(db)
    return {"message": f"Seeded {seeded} initial users.", "seededCount": seeded}

@router.get("/rbac-matrix", response_model=List[RbacCapabilityResponse])
async def get_rbac_matrix():
    """
    Retrieve the full RBAC Capability Permissions Matrix across roles.
    """
    return IAMService.get_rbac_matrix()

@router.get("/{user_id}", response_model=SystemUserResponse)
async def get_user(user_id: str, db: AsyncSession = Depends(get_db)):
    """
    Retrieve identity details for a specific user ID.
    """
    user = await IAMService.get_user(db, user_id)
    return to_user_response(user)

@router.patch("/{user_id}/status", response_model=SystemUserResponse)
async def update_user_status(
    user_id: str,
    status_in: StatusUpdateRequest,
    db: AsyncSession = Depends(get_db)
):
    """
    Explicitly set account status (ACTIVE or SUSPENDED).
    """
    user = await IAMService.update_status(db, user_id, status_in.status)
    return to_user_response(user)

@router.post("/{user_id}/toggle-status", response_model=SystemUserResponse)
async def toggle_user_status(user_id: str, db: AsyncSession = Depends(get_db)):
    """
    Toggle user account status between ACTIVE and SUSPENDED.
    """
    user = await IAMService.toggle_status(db, user_id)
    return to_user_response(user)

@router.post("/{user_id}/reset-password", status_code=status.HTTP_200_OK)
async def reset_password(
    user_id: str,
    req: PasswordResetRequest,
    db: AsyncSession = Depends(get_db)
):
    """
    Reset a user's password in the directory.
    """
    user = await IAMService.reset_password(db, user_id, req.newPassword)
    return {
        "userId": user.id,
        "username": user.username,
        "message": f"Password updated for user @{user.username}."
    }

@router.post("/{user_id}/generate-token")
async def generate_api_token(user_id: str, db: AsyncSession = Depends(get_db)):
    """
    Generate a new scoped API token for a user or service account.
    """
    return await IAMService.generate_api_token(db, user_id)

@router.post("/{user_id}/reset-mfa")
async def reset_mfa_challenge(user_id: str, db: AsyncSession = Depends(get_db)):
    """
    Dispatch an MFA challenge reset to the identity's registered email.
    """
    return await IAMService.reset_mfa(db, user_id)

@router.delete("/{user_id}")
async def delete_user(user_id: str, db: AsyncSession = Depends(get_db)):
    """
    Delete / de-provision an identity from the directory.
    """
    return await IAMService.delete_user(db, user_id)
