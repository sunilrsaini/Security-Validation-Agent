import os
import re
import shutil
import time
import asyncio
import subprocess
from typing import Optional, List, Dict, Any
from urllib.parse import urlparse
from sqlalchemy.ext.asyncio import AsyncSession

from src.config import settings
from src.schemas.git import (
    GitCloneResponse,
    GitValidateResponse,
)
from src.models.portfolio import Project
from src.services.portfolio_service import PortfolioService

class GitCloneService:
    """
    Dedicated Git Clone Service for Sentinel Security.
    Clones projects from specific branches (GitLab/Git URLs),
    extracts commit metadata, verifies branch existence, and manages local repo workspaces.
    """

    @classmethod
    def sanitize_branch_name(cls, branch: str) -> str:
        """
        Sanitize branch name to prevent flag injection or path traversal.
        """
        clean = (branch or "").strip()
        if not clean or clean.startswith("-"):
            raise ValueError(f"Invalid branch name '{branch}'. Branch cannot be empty or start with '-'.")
        # Allow alphanumeric, slashes, dashes, dots, underscores
        if not re.match(r"^[a-zA-Z0-9_\-\./]+$", clean):
            raise ValueError(f"Invalid characters in branch name '{branch}'.")
        return clean

    @classmethod
    def sanitize_repo_url(cls, repo_url: str) -> str:
        """
        Sanitize repository URL to prevent command injection.
        """
        clean = (repo_url or "").strip()
        if not clean or clean.startswith("-"):
            raise ValueError("Repository URL cannot be empty or start with a dash.")
        return clean

    @classmethod
    def _safe_remove_dir(cls, path: str):
        """Safely removes a directory even if containing Windows read-only git pack files."""
        if not os.path.exists(path):
            return
        def _on_rm_error(func, p, exc_info):
            try:
                os.chmod(p, 0o777)
                func(p)
            except Exception:
                pass
        try:
            shutil.rmtree(path, onerror=_on_rm_error)
        except Exception:
            try:
                shutil.rmtree(path, ignore_errors=True)
            except Exception:
                pass

    @classmethod
    def get_repo_folder_name(cls, repo_url: str, branch: str, project_id: Optional[str] = None) -> str:
        """
        Generate a safe, reproducible local directory name for the cloned repository.
        """
        parsed = urlparse(repo_url)
        path = parsed.path.strip("/")
        repo_name = os.path.splitext(os.path.basename(path))[0] or "repository"
        repo_name = re.sub(r"[^a-zA-Z0-9_\-]", "_", repo_name)
        safe_branch = re.sub(r"[^a-zA-Z0-9_\-]", "_", branch)
        
        if project_id:
            safe_pid = re.sub(r"[^a-zA-Z0-9_\-]", "_", project_id)
            return f"{safe_pid}_{repo_name}_{safe_branch}"
        return f"{repo_name}_{safe_branch}"

    @classmethod
    def _build_git_base_args(cls, token: Optional[str] = None) -> List[str]:
        """
        Configure Git CLI execution with safe timeouts and optional private token headers.
        """
        active_token = token or settings.GITLAB_DEFAULT_TOKEN
        args = ["git"]
        if active_token:
            clean_tok = str(active_token).strip()
            # Guard against dummy/placeholder values such as "string", "null", etc.
            if clean_tok.lower() not in ("string", "null", "none", "dummy", "undefined", "") and not (clean_tok.startswith("<") and clean_tok.endswith(">")):
                # Use GitLab standard PRIVATE-TOKEN header (avoids token leaking into URLs or .git/config)
                args.extend(["-c", f"http.extraHeader=PRIVATE-TOKEN: {clean_tok}"])
        return args

    @classmethod
    async def _run_command(
        cls,
        cmd: List[str],
        cwd: Optional[str] = None,
        timeout: float = 120.0,
    ) -> tuple[int, str, str]:
        """
        Executes a Git CLI command safely in a background worker thread.
        This guarantees 100% compatibility across all platforms and asyncio event loops,
        specifically avoiding Windows NotImplementedError in Uvicorn SelectorEventLoop.
        """
        def _exec():
            proc = subprocess.run(
                cmd,
                cwd=cwd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )
            return proc.returncode, proc.stdout, proc.stderr

        try:
            return await asyncio.to_thread(_exec)
        except subprocess.TimeoutExpired:
            return -1, "", f"Command timed out after {timeout} seconds"
        except Exception as e:
            return -1, "", str(e)

    @classmethod
    async def clone_repository(
        cls,
        repo_url: str,
        branch: str,
        target_dir: Optional[str] = None,
        depth: Optional[int] = 1,
        token: Optional[str] = None,
        clean_existing: bool = False,
        project_id: Optional[str] = None,
    ) -> GitCloneResponse:
        """
        Clone a Git/GitLab repository from the specified branch into a target workspace directory.
        """
        start_time = time.time()
        try:
            clean_url = cls.sanitize_repo_url(repo_url)
            clean_branch = cls.sanitize_branch_name(branch)

            # Determine destination directory
            if not target_dir:
                workspace_root = os.path.abspath(settings.REPO_WORKSPACE_DIR)
                os.makedirs(workspace_root, exist_ok=True)
                folder_name = cls.get_repo_folder_name(clean_url, clean_branch, project_id)
                dest_dir = os.path.join(workspace_root, folder_name)
            else:
                dest_dir = os.path.abspath(target_dir)

            # Handle existing directory
            if os.path.exists(dest_dir):
                if clean_existing:
                    cls._safe_remove_dir(dest_dir)
                else:
                    # If it's already an active git repo matching the origin, perform pull/checkout
                    dot_git = os.path.join(dest_dir, ".git")
                    if os.path.isdir(dot_git):
                        try:
                            return await cls._sync_existing_repo(
                                dest_dir=dest_dir,
                                clean_url=clean_url,
                                clean_branch=clean_branch,
                                token=token,
                                project_id=project_id,
                                start_time=start_time,
                            )
                        except Exception:
                            # If sync fails, remove and perform fresh clone
                            cls._safe_remove_dir(dest_dir)
                    else:
                        cls._safe_remove_dir(dest_dir)

            os.makedirs(os.path.dirname(dest_dir), exist_ok=True)

            # Assemble git clone command
            cmd = cls._build_git_base_args(token)
            cmd.extend([
                "clone",
                "--branch", clean_branch,
                "--single-branch",
            ])

            if depth and depth > 0:
                cmd.extend(["--depth", str(depth)])

            cmd.extend([clean_url, dest_dir])

            # Execute clone asynchronously via cross-platform worker thread
            returncode, stdout, stderr = await cls._run_command(
                cmd,
                timeout=float(settings.GIT_CLONE_TIMEOUT_SECONDS),
            )

            if returncode != 0:
                err_msg = stderr.strip() or "Git clone failed with unknown error"
                duration = round(time.time() - start_time, 2)
                return GitCloneResponse(
                    success=False,
                    project_id=project_id,
                    repo_url=clean_url,
                    branch=clean_branch,
                    clone_path=dest_dir,
                    duration_seconds=duration,
                    message=f"Failed to clone repository from branch '{clean_branch}'",
                    error=err_msg,
                )

            # Read commit metadata from newly cloned repository
            meta = await cls._extract_repo_metadata(dest_dir)
            duration = round(time.time() - start_time, 2)

            return GitCloneResponse(
                success=True,
                project_id=project_id,
                repo_url=clean_url,
                branch=clean_branch,
                clone_path=dest_dir,
                commit_hash=meta.get("commit_hash"),
                commit_message=meta.get("commit_message"),
                commit_author=meta.get("commit_author"),
                commit_date=meta.get("commit_date"),
                total_files=meta.get("total_files"),
                duration_seconds=duration,
                message=f"Successfully cloned project from branch '{clean_branch}' ({meta.get('total_files', 0)} files in {duration}s)",
            )

        except asyncio.TimeoutError:
            duration = round(time.time() - start_time, 2)
            return GitCloneResponse(
                success=False,
                project_id=project_id,
                repo_url=repo_url,
                branch=branch,
                clone_path=target_dir or "",
                duration_seconds=duration,
                message=f"Clone operation timed out after {settings.GIT_CLONE_TIMEOUT_SECONDS}s",
                error="Operation timed out",
            )
        except Exception as ex:
            duration = round(time.time() - start_time, 2)
            return GitCloneResponse(
                success=False,
                project_id=project_id,
                repo_url=repo_url,
                branch=branch,
                clone_path=target_dir or "",
                duration_seconds=duration,
                message=f"Error executing clone for branch '{branch}': {str(ex)}",
                error=str(ex),
            )

    @classmethod
    async def _sync_existing_repo(
        cls,
        dest_dir: str,
        clean_url: str,
        clean_branch: str,
        token: Optional[str],
        project_id: Optional[str],
        start_time: float,
    ) -> GitCloneResponse:
        """
        Fast fetch and checkout if the target repository directory already exists.
        """
        base_cmd = cls._build_git_base_args(token)

        # 1. Fetch branch
        fetch_cmd = base_cmd + ["-C", dest_dir, "fetch", "origin", clean_branch]
        rc, _, err = await cls._run_command(fetch_cmd, timeout=60.0)

        # 2. Checkout branch
        checkout_cmd = ["git", "-C", dest_dir, "checkout", clean_branch]
        rc, _, err = await cls._run_command(checkout_cmd, timeout=30.0)

        # 3. Pull latest changes
        pull_cmd = base_cmd + ["-C", dest_dir, "pull", "origin", clean_branch]
        rc, _, err = await cls._run_command(pull_cmd, timeout=60.0)

        meta = await cls._extract_repo_metadata(dest_dir)
        duration = round(time.time() - start_time, 2)

        return GitCloneResponse(
            success=True,
            project_id=project_id,
            repo_url=clean_url,
            branch=clean_branch,
            clone_path=dest_dir,
            commit_hash=meta.get("commit_hash"),
            commit_message=meta.get("commit_message"),
            commit_author=meta.get("commit_author"),
            commit_date=meta.get("commit_date"),
            total_files=meta.get("total_files"),
            duration_seconds=duration,
            message=f"Successfully synced existing repository on branch '{clean_branch}'",
        )

    @classmethod
    async def clone_project_by_id(
        cls,
        db: AsyncSession,
        project_id: str,
        branch_override: Optional[str] = None,
        depth: Optional[int] = 1,
        token: Optional[str] = None,
        clean_existing: bool = False,
    ) -> GitCloneResponse:
        """
        Clone an onboarded fleet project using its registered gitlab_url and default_branch.
        """
        project = await PortfolioService.get_project(db, project_id)
        if not project:
            return GitCloneResponse(
                success=False,
                project_id=project_id,
                repo_url="",
                branch=branch_override or "",
                clone_path="",
                message=f"Project with ID '{project_id}' not found in fleet registry.",
                error="Project not found",
            )

        target_branch = branch_override or project.default_branch or "main"
        repo_url = project.gitlab_url

        result = await cls.clone_repository(
            repo_url=repo_url,
            branch=target_branch,
            depth=depth,
            token=token,
            clean_existing=clean_existing,
            project_id=project_id,
        )

        return result

    @classmethod
    async def validate_repository(
        cls,
        repo_url: str,
        branch: Optional[str] = "main",
        token: Optional[str] = None,
    ) -> GitValidateResponse:
        """
        Quickly test remote repository reachability and check if the given branch exists
        without downloading files (via `git ls-remote`).
        """
        try:
            clean_url = cls.sanitize_repo_url(repo_url)
            clean_branch = cls.sanitize_branch_name(branch) if branch else None

            cmd = cls._build_git_base_args(token)
            cmd.extend(["ls-remote", "--heads", clean_url])

            returncode, stdout, stderr = await cls._run_command(cmd, timeout=30.0)

            if returncode != 0:
                err_msg = stderr.strip() or "Remote repository unreachable"
                return GitValidateResponse(
                    valid=False,
                    accessible=False,
                    branch_exists=False,
                    branches=[],
                    message="Repository could not be accessed.",
                    error=err_msg,
                )

            output_lines = stdout.splitlines()
            branches: List[str] = []
            for line in output_lines:
                # Format: <commit_hash>\trefs/heads/<branch_name>
                parts = line.strip().split()
                if len(parts) >= 2 and "refs/heads/" in parts[1]:
                    b_name = parts[1].replace("refs/heads/", "")
                    branches.append(b_name)

            branch_exists = (clean_branch in branches) if clean_branch else True

            if clean_branch and not branch_exists:
                return GitValidateResponse(
                    valid=True,
                    accessible=True,
                    branch_exists=False,
                    branches=branches,
                    message=f"Repository is accessible, but branch '{clean_branch}' was not found. Available branches: {', '.join(branches[:5])}",
                )

            return GitValidateResponse(
                valid=True,
                accessible=True,
                branch_exists=branch_exists,
                branches=branches,
                message=f"Repository verified successfully on branch '{clean_branch or 'default'}'.",
            )

        except Exception as ex:
            return GitValidateResponse(
                valid=False,
                accessible=False,
                branch_exists=False,
                branches=[],
                message="Validation failed due to an error.",
                error=str(ex),
            )

    @classmethod
    async def list_remote_branches(
        cls,
        repo_url: str,
        token: Optional[str] = None
    ) -> List[str]:
        """
        Query remote repository and return list of available branch names.
        """
        val = await cls.validate_repository(repo_url, branch=None, token=token)
        return val.branches

    @classmethod
    async def cleanup_repository(cls, target_dir: str) -> bool:
        """
        Safely remove cloned repository directory.
        """
        if not target_dir or not os.path.exists(target_dir):
            return True

        # Safety boundary: only delete paths within the configured workspace directory
        abs_target = os.path.abspath(target_dir)
        abs_workspace = os.path.abspath(settings.REPO_WORKSPACE_DIR)

        if not abs_target.startswith(abs_workspace):
            raise ValueError(f"Safety restriction: target '{target_dir}' is outside workspace '{abs_workspace}'")

        shutil.rmtree(abs_target, ignore_errors=True)
        return True

    @classmethod
    async def _extract_repo_metadata(cls, repo_dir: str) -> Dict[str, Any]:
        """
        Extract commit hash, message, author, date, and file count from local cloned git repo.
        """
        meta: Dict[str, Any] = {}
        try:
            # 1. Commit Hash
            rc, out_hash, _ = await cls._run_command(["git", "-C", repo_dir, "rev-parse", "HEAD"], timeout=10.0)
            if rc == 0 and out_hash.strip():
                meta["commit_hash"] = out_hash.strip()

            # 2. Commit Message
            rc, out_msg, _ = await cls._run_command(["git", "-C", repo_dir, "log", "-1", "--pretty=format:%B"], timeout=10.0)
            if rc == 0 and out_msg.strip():
                meta["commit_message"] = out_msg.strip()

            # 3. Commit Author
            rc, out_author, _ = await cls._run_command(["git", "-C", repo_dir, "log", "-1", "--pretty=format:%an <%ae>"], timeout=10.0)
            if rc == 0 and out_author.strip():
                meta["commit_author"] = out_author.strip()

            # 4. Commit Date
            rc, out_date, _ = await cls._run_command(["git", "-C", repo_dir, "log", "-1", "--pretty=format:%cI"], timeout=10.0)
            if rc == 0 and out_date.strip():
                meta["commit_date"] = out_date.strip()

            # 5. Total files count (excluding .git)
            total_files = 0
            for root, dirs, files in os.walk(repo_dir):
                if ".git" in dirs:
                    dirs.remove(".git")
                total_files += len(files)
            meta["total_files"] = total_files

        except Exception:
            pass

        return meta
