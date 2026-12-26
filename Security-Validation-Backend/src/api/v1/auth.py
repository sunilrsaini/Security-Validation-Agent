from fastapi import APIRouter, Depends, Header
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel
from typing import Optional
from sqlalchemy.ext.asyncio import AsyncSession

from src.database import get_db
from src.schemas.iam import SystemUserCreate, SystemUserResponse, Token
from src.services.iam_service import IAMService, to_user_response
from src.models.iam import SystemUser
from src.core.auth import get_current_user, revoke_token

router = APIRouter()

class JsonLoginRequest(BaseModel):
    username: str
    password: str

class LogoutRequest(BaseModel):
    reason: Optional[str] = "user_logout"

@router.post("/register", response_model=SystemUserResponse)
async def register(user_in: SystemUserCreate, db: AsyncSession = Depends(get_db)):
    """Register/provision a new user."""
    new_user = await IAMService.register_user(db, user_in)
    return to_user_response(new_user)

@router.post("/login", response_model=Token)
async def login(form_data: OAuth2PasswordRequestForm = Depends(), db: AsyncSession = Depends(get_db)):
    """OAuth2 compatible token login using form data (username or email)."""
    return await IAMService.authenticate_user(db, form_data.username, form_data.password)

@router.post("/login/json", response_model=Token)
async def login_json(req: JsonLoginRequest, db: AsyncSession = Depends(get_db)):
    """JSON payload token login for frontend direct authentication."""
    return await IAMService.authenticate_user(db, req.username, req.password)

@router.get("/me", response_model=SystemUserResponse)
async def read_users_me(current_user: SystemUser = Depends(get_current_user)):
    """Get current authenticated user profile."""
    return to_user_response(current_user)

@router.post("/logout")
async def logout(
    req: Optional[LogoutRequest] = None,
    authorization: Optional[str] = Header(None)
):
    """
    Destroys the active session by revoking the access token.
    Can be invoked by user signout or automatic inactivity timeout.
    """
    token_str = None
    if authorization:
        parts = authorization.split()
        if len(parts) == 2 and parts[0].lower() == "bearer":
            token_str = parts[1]
        elif len(parts) == 1:
            token_str = parts[0]
            
    if token_str:
        revoke_token(token_str)
        
    reason_label = req.reason if req and req.reason else "user_logout"
    return {
        "status": "success",
        "message": "Session destroyed successfully",
        "reason": reason_label
    }

