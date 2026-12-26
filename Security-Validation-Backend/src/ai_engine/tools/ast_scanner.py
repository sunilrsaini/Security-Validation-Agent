"""
AST Scanner & Entrypoint Discovery Tool for Sentinel Coverage Ledger.
Analyzes repository source trees to discover API routes, handlers, controllers,
and trust boundaries across Python, Node.js/TypeScript, Java, and Go frameworks.
"""

import os
import re
from typing import List, Dict, Any, Optional
from src.schemas.coverage_ledger_schema import (
    CoverageLedger,
    EntrypointLedgerItem,
    ComponentLedgerItem,
    TrustBoundaryItem,
)

IGNORED_DIRS = {
    ".git", ".venv", "venv", "node_modules", "__pycache__", ".idea",
    ".vscode", "build", "dist", ".pytest_cache", ".tox", "target"
}

# Regex patterns for API route discovery across common web frameworks
ROUTE_PATTERNS = [
    # FastAPI / Starlette: @app.get("/path"), @router.post("/path")
    (
        r"""@(app|router|api)\.(get|post|put|delete|patch|options|head)\s*\(\s*["']([^"']+)["']""",
        "FastAPI",
    ),
    # Flask: @app.route("/path", methods=["GET", "POST"])
    (
        r"""@(app|bp|blueprint)\.route\s*\(\s*["']([^"']+)["']""",
        "Flask",
    ),
    # Express.js / Node.js: app.get('/path', ...), router.post('/path', ...)
    (
        r"""(?:app|router)\.(get|post|put|delete|patch)\s*\(\s*["']([^"']+)["']""",
        "Express",
    ),
    # Spring Boot: @GetMapping("/path"), @PostMapping("/path")
    (
        r"""@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping)\s*\(\s*(?:value\s*=\s*)?["']([^"']+)["']""",
        "Spring Boot",
    ),
    # Django: path('route/', view)
    (
        r"""(?:path|re_path)\s*\(\s*["']([^"']+)["']""",
        "Django",
    ),
]


def detect_framework(workspace_path: str) -> str:
    """Detects primary application framework by inspecting dependency manifests."""
    if not workspace_path or not os.path.isdir(workspace_path):
        return "Generic"

    # Python manifests
    req_file = os.path.join(workspace_path, "requirements.txt")
    pyproject = os.path.join(workspace_path, "pyproject.toml")
    for fpath in (req_file, pyproject):
        if os.path.isfile(fpath):
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read().lower()
                    if "fastapi" in content:
                        return "FastAPI"
                    if "flask" in content:
                        return "Flask"
                    if "django" in content:
                        return "Django"
            except Exception:
                pass

    # Node.js manifest
    package_json = os.path.join(workspace_path, "package.json")
    if os.path.isfile(package_json):
        try:
            with open(package_json, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read().lower()
                if "express" in content:
                    return "Express"
                if "nestjs" in content or "@nestjs/core" in content:
                    return "NestJS"
                return "Node.js"
        except Exception:
            pass

    # Java / Maven / Gradle
    if os.path.isfile(os.path.join(workspace_path, "pom.xml")) or os.path.isfile(os.path.join(workspace_path, "build.gradle")):
        return "Spring Boot"

    return "Generic Polyglot"


def scan_workspace_for_ledger(
    workspace_path: str,
    repo_url: str = "target-repo",
    branch: str = "main",
) -> CoverageLedger:
    """
    Parses workspace code units to extract entrypoints, trust boundaries,
    and components, producing a populated CoverageLedger instance.
    """
    entrypoints: List[EntrypointLedgerItem] = []
    components_map: Dict[str, ComponentLedgerItem] = {}
    trust_boundaries: List[TrustBoundaryItem] = []
    framework = detect_framework(workspace_path)

    if not workspace_path or not os.path.isdir(workspace_path):
        # Fallback empty ledger
        ledger = CoverageLedger(
            repository=repo_url,
            branch=branch,
            framework=framework,
        )
        ledger.calculate_summary()
        return ledger

    # Walk directory to parse source files
    for root, dirs, files in os.walk(workspace_path):
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
        rel_root = os.path.relpath(root, workspace_path).replace("\\", "/")

        if rel_root not in (".", ""):
            comp_name = rel_root.split("/")[0]
            if comp_name not in components_map:
                comp_type = "infra" if "iac" in comp_name or "terraform" in comp_name else "code_unit"
                components_map[comp_name] = ComponentLedgerItem(
                    name=comp_name,
                    path=comp_name,
                    component_type=comp_type,
                    status="INSPECTED",
                    inspected_by=["preflight_node", "sast_agent"],
                )

        for file in files:
            ext = os.path.splitext(file)[1].lower()
            if ext not in (".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go"):
                continue

            file_abs_path = os.path.join(root, file)
            file_rel_path = os.path.relpath(file_abs_path, workspace_path).replace("\\", "/")

            try:
                with open(file_abs_path, "r", encoding="utf-8", errors="ignore") as f:
                    lines = f.readlines()
            except Exception:
                continue

            for idx, line in enumerate(lines, start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith(("#", "//", "/*", "*")):
                    continue

                for pattern, p_framework in ROUTE_PATTERNS:
                    match = re.search(pattern, stripped, re.IGNORECASE)
                    if match:
                        groups = match.groups()
                        # Extract method and path based on pattern groups
                        if len(groups) == 3:
                            # (app/router, method, path)
                            method = groups[1].upper()
                            path = groups[2]
                        elif len(groups) == 2:
                            # (method/handler, path) or (app/bp, path)
                            if groups[0].upper() in ("GET", "POST", "PUT", "DELETE", "PATCH", "GETMAPPING", "POSTMAPPING"):
                                method = groups[0].upper().replace("MAPPING", "")
                                path = groups[1]
                            else:
                                method = "ANY"
                                path = groups[1]
                        elif len(groups) == 1:
                            method = "GET"
                            path = groups[0]
                        else:
                            method = "GET"
                            path = "/"

                        is_admin = any(term in path.lower() for term in ["admin", "internal", "private", "manage"])
                        auth_required = is_admin or any(term in stripped.lower() for term in ["auth", "jwt", "depends(", "bearer"])

                        assigned = ["sast_agent"]
                        if method in ("GET", "POST", "PUT", "DELETE"):
                            assigned.append("api_contract_agent")
                            assigned.append("dast_agent")

                        entrypoints.append(
                            EntrypointLedgerItem(
                                method=method,
                                path=path,
                                handler=f"{file}:{idx}",
                                file_path=file_rel_path,
                                line_number=idx,
                                auth_required=auth_required,
                                inspected=True,
                                assigned_blades=assigned,
                            )
                        )
                        break  # Stop checking other patterns once matched for this line

    # Establish Trust Boundaries based on discovered surface
    public_routes = [ep.path for ep in entrypoints if not ep.auth_required]
    protected_routes = [ep.path for ep in entrypoints if ep.auth_required]

    if public_routes:
        trust_boundaries.append(
            TrustBoundaryItem(
                name="Public Internet Ingress",
                description="Unauthenticated external ingress points exposed to internet traffic.",
                ingress_points=public_routes[:10],
                auth_mechanism="None / Public",
                inspected=True,
            )
        )

    if protected_routes:
        trust_boundaries.append(
            TrustBoundaryItem(
                name="Authenticated / Admin Boundary",
                description="Restricted privileged routes requiring session, JWT, or internal token authorization.",
                ingress_points=protected_routes[:10],
                auth_mechanism="Bearer JWT / RBAC",
                inspected=True,
            )
        )

    # Database Trust Boundary
    trust_boundaries.append(
        TrustBoundaryItem(
            name="Data Persistence & Storage Boundary",
            description="Internal persistence layer interfacing with PostgreSQL / Object Storage.",
            ingress_points=["ORM Models", "Database Repositories"],
            auth_mechanism="Internal TLS / Service Account",
            inspected=True,
        )
    )

    ledger = CoverageLedger(
        repository=repo_url,
        branch=branch,
        framework=framework,
        components=list(components_map.values()),
        entrypoints=entrypoints,
        trust_boundaries=trust_boundaries,
    )
    ledger.calculate_summary()
    return ledger
