from pydantic import BaseModel, Field
from typing import Optional, List

class GitCloneRequest(BaseModel):
    """
    Request model for cloning a Git / GitLab repository from a specified branch.
    """
    repo_url: str = Field(..., description="Git / GitLab repository URL (HTTP/HTTPS/SSH)")
    branch: str = Field(..., description="Target branch name to clone (e.g., 'main', 'master', 'develop')")
    target_dir: Optional[str] = Field(None, description="Optional custom destination directory")
    depth: Optional[int] = Field(1, description="Clone depth (1 for shallow clone, None or 0 for full clone)")
    token: Optional[str] = Field(None, description="Optional GitLab personal access token or deploy token")
    clean_existing: bool = Field(False, description="Whether to purge existing directory if already present")

class ProjectCloneRequest(BaseModel):
    """
    Request model for cloning an already onboarded project by project ID.
    Uses gitlab_url and default_branch by default, with optional override.
    """
    branch_override: Optional[str] = Field(None, description="Optional branch override (defaults to project.default_branch)")
    depth: Optional[int] = Field(1, description="Clone depth (default: 1 for fast shallow clone)")
    token: Optional[str] = Field(None, description="Optional GitLab personal access token or deploy token")
    clean_existing: bool = Field(False, description="Whether to purge existing directory if already present")

class GitValidateRequest(BaseModel):
    """
    Request model for testing repository accessibility and branch existence.
    """
    repo_url: str = Field(..., description="Git / GitLab repository URL")
    branch: Optional[str] = Field("main", description="Branch name to verify")
    token: Optional[str] = Field(None, description="Optional GitLab token for private repositories")

class GitCloneResponse(BaseModel):
    """
    Result returned upon repository clone execution.
    """
    success: bool
    project_id: Optional[str] = None
    repo_url: str
    branch: str
    clone_path: str
    commit_hash: Optional[str] = None
    commit_message: Optional[str] = None
    commit_author: Optional[str] = None
    commit_date: Optional[str] = None
    total_files: Optional[int] = None
    duration_seconds: Optional[float] = None
    message: str
    error: Optional[str] = None

class GitValidateResponse(BaseModel):
    """
    Result returned upon testing repository and branch existence.
    """
    valid: bool
    accessible: bool
    branch_exists: bool
    branches: List[str] = Field(default_factory=list)
    message: str
    error: Optional[str] = None
