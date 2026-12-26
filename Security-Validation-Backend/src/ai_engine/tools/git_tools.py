"""
Git Tools: Workspace and filesystem utilities for locating cloned code,
enumerating source files, and discovering project structure.
"""

import os
from typing import List, Dict, Optional
from src.config import settings


def get_project_workspace(project_id: Optional[str] = None, repo_url: Optional[str] = None) -> Optional[str]:
    """
    Locates the active workspace directory for a project or repository URL.
    Checks the configured REPO_WORKSPACE_DIR first.
    """
    base_dir = os.path.abspath(settings.REPO_WORKSPACE_DIR)
    
    # 1. Check by Project ID directory
    if project_id:
        proj_dir = os.path.join(base_dir, project_id)
        if os.path.isdir(proj_dir):
            return proj_dir
            
    # 2. Check by repo slug
    if repo_url:
        slug = repo_url.rstrip("/").split("/")[-1].replace(".git", "")
        slug_dir = os.path.join(base_dir, slug)
        if os.path.isdir(slug_dir):
            return slug_dir
            
    # 3. Check base directory if non-empty
    if os.path.isdir(base_dir) and any(os.scandir(base_dir)):
        # Look for the newest subdirectory
        subdirs = [os.path.join(base_dir, d) for d in os.listdir(base_dir) if os.path.isdir(os.path.join(base_dir, d))]
        if subdirs:
            subdirs.sort(key=lambda s: os.path.getmtime(s), reverse=True)
            return subdirs[0]
            
    return None


def collect_repo_files(workspace_path: str) -> Dict[str, List[str]]:
    """
    Discovers files in workspace categorized by file category.
    """
    categorized: Dict[str, List[str]] = {
        "source": [],
        "manifests": [],
        "iac": [],
        "configs": [],
        "all": [],
    }
    
    if not workspace_path or not os.path.isdir(workspace_path):
        return categorized

    source_exts = {".py", ".ts", ".tsx", ".js", ".jsx", ".go", ".java", ".c", ".cpp", ".cs", ".rb", ".php"}
    manifest_names = {"package.json", "package-lock.json", "requirements.txt", "Pipfile", "pom.xml", "go.mod", "Cargo.toml"}
    iac_exts = {".tf", ".tfvars", ".dockerfile"}
    iac_names = {"Dockerfile", "docker-compose.yml", "docker-compose.yaml"}
    config_exts = {".env", ".yaml", ".yml", ".json", ".xml", ".ini", ".conf", ".toml"}
    
    ignore_dirs = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", ".idea"}

    for root, dirs, files in os.walk(workspace_path):
        dirs[:] = [d for d in dirs if d not in ignore_dirs]
        for f in files:
            full_path = os.path.join(root, f)
            rel_path = os.path.relpath(full_path, workspace_path).replace("\\", "/")
            categorized["all"].append(rel_path)
            
            ext = os.path.splitext(f)[1].lower()
            if ext in source_exts:
                categorized["source"].append(rel_path)
            elif f in manifest_names:
                categorized["manifests"].append(rel_path)
            elif ext in iac_exts or f in iac_names or ("k8s" in rel_path.lower() and ext in {".yaml", ".yml"}):
                categorized["iac"].append(rel_path)
            elif ext in config_exts:
                categorized["configs"].append(rel_path)

    return categorized
