from fastapi import APIRouter, HTTPException, status, Query
from typing import List, Optional

from src.schemas.git import (
    GitCloneRequest,
    GitCloneResponse,
    GitValidateRequest,
    GitValidateResponse,
)
from src.services.git_clone_service import GitCloneService

router = APIRouter()

@router.post("/clone", response_model=GitCloneResponse, status_code=status.HTTP_200_OK)
async def clone_repository(payload: GitCloneRequest):
    """
    Clone a repository from a specific branch into the Sentinel workspace.
    Accepts GitLab / Git repository URL and branch name.
    """
    result = await GitCloneService.clone_repository(
        repo_url=payload.repo_url,
        branch=payload.branch,
        target_dir=payload.target_dir,
        depth=payload.depth,
        token=payload.token,
        clean_existing=payload.clean_existing,
    )
    if not result.success:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=result.error or result.message,
        )
    return result

@router.post("/validate", response_model=GitValidateResponse, status_code=status.HTTP_200_OK)
async def validate_repository(payload: GitValidateRequest):
    """
    Validate whether a Git/GitLab repository is reachable and whether the given branch exists.
    """
    result = await GitCloneService.validate_repository(
        repo_url=payload.repo_url,
        branch=payload.branch,
        token=payload.token,
    )
    return result

@router.get("/branches", response_model=List[str], status_code=status.HTTP_200_OK)
async def list_remote_branches(
    repo_url: str = Query(..., description="Git / GitLab repository URL"),
    token: Optional[str] = Query(None, description="Optional private access token")
):
    """
    Retrieve all remote branches available on the specified repository.
    """
    branches = await GitCloneService.list_remote_branches(repo_url=repo_url, token=token)
    return branches

@router.delete("/cleanup", status_code=status.HTTP_200_OK)
async def cleanup_repository_directory(
    target_dir: str = Query(..., description="Path to the cloned repository directory to remove")
):
    """
    Safely clean up and remove a cloned repository directory from the workspace.
    """
    try:
        success = await GitCloneService.cleanup_repository(target_dir)
        return {"status": "success", "cleaned": success, "path": target_dir}
    except Exception as ex:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ex))
