"""
Unit Tests for Sentinel AST Scanner & Preflight Coverage Ledger (Phase 3).
Validates framework detection, multi-framework route discovery,
trust boundary mapping, and preflight_node execution.
"""

import os
import tempfile
import json
import pytest
from src.ai_engine.tools.ast_scanner import (
    detect_framework,
    scan_workspace_for_ledger,
)
from src.ai_engine.agents.preflight.node import preflight_node
from src.ai_engine.state import ValidationState


def test_detect_framework_fastapi():
    with tempfile.TemporaryDirectory() as tmpdir:
        req_path = os.path.join(tmpdir, "requirements.txt")
        with open(req_path, "w", encoding="utf-8") as f:
            f.write("fastapi==0.110.0\nuvicorn==0.28.0\npydantic>=2.0\n")

        assert detect_framework(tmpdir) == "FastAPI"


def test_detect_framework_express():
    with tempfile.TemporaryDirectory() as tmpdir:
        pkg_path = os.path.join(tmpdir, "package.json")
        with open(pkg_path, "w", encoding="utf-8") as f:
            f.write(json.dumps({"dependencies": {"express": "^4.18.2", "cors": "^2.8.5"}}))

        assert detect_framework(tmpdir) == "Express"


def test_scan_workspace_for_ledger_fastapi_and_express():
    with tempfile.TemporaryDirectory() as tmpdir:
        # Create a Python FastAPI route file
        api_dir = os.path.join(tmpdir, "app", "api")
        os.makedirs(api_dir, exist_ok=True)
        py_file = os.path.join(api_dir, "routes.py")
        with open(py_file, "w", encoding="utf-8") as f:
            f.write(
                'from fastapi import APIRouter\n'
                'router = APIRouter()\n\n'
                '@router.get("/api/v1/health")\n'
                'async def health():\n'
                '    return {"status": "ok"}\n\n'
                '@router.post("/api/v1/users/login")\n'
                'async def login(req: dict):\n'
                '    return {"token": "xyz"}\n\n'
                '@router.delete("/api/v1/admin/users/{user_id}")\n'
                'async def delete_user(user_id: str):\n'
                '    return {"deleted": True}\n'
            )

        # Create requirements.txt
        with open(os.path.join(tmpdir, "requirements.txt"), "w") as f:
            f.write("fastapi\n")

        ledger = scan_workspace_for_ledger(tmpdir, repo_url="https://github.com/org/test-api", branch="dev")

        assert ledger.framework == "FastAPI"
        assert len(ledger.entrypoints) == 3

        paths = [ep.path for ep in ledger.entrypoints]
        assert "/api/v1/health" in paths
        assert "/api/v1/users/login" in paths
        assert "/api/v1/admin/users/{user_id}" in paths

        methods = [ep.method for ep in ledger.entrypoints]
        assert "GET" in methods
        assert "POST" in methods
        assert "DELETE" in methods

        # Verify admin route flagged with auth_required
        admin_ep = next(ep for ep in ledger.entrypoints if "admin" in ep.path)
        assert admin_ep.auth_required is True

        # Verify trust boundaries created
        boundary_names = [tb.name for tb in ledger.trust_boundaries]
        assert "Public Internet Ingress" in boundary_names
        assert "Authenticated / Admin Boundary" in boundary_names

        assert ledger.summary.coverage_percent == 100.0


@pytest.mark.asyncio
async def test_preflight_node_initializes_ledger_file():
    with tempfile.TemporaryDirectory() as tmpdir:
        # Create minimal source file
        src_file = os.path.join(tmpdir, "main.py")
        with open(src_file, "w", encoding="utf-8") as f:
            f.write(
                'from fastapi import FastAPI\n'
                'app = FastAPI()\n'
                '@app.get("/status")\n'
                'def status(): return {}\n'
            )

        state: ValidationState = {
            "repo_url": "https://github.com/org/preflight-test",
            "branch": "main",
            "workspace_path": tmpdir,
        }

        output = await preflight_node(state)

        assert "coverage_ledger" in output
        assert output["coverage_ledger"]["repository"] == "https://github.com/org/preflight-test"
        assert len(output["coverage_ledger"]["entrypoints"]) == 1
        assert output["coverage_ledger"]["entrypoints"][0]["path"] == "/status"

        # Verify coverage-ledger.json written to disk
        ledger_disk_path = os.path.join(tmpdir, "coverage-ledger.json")
        assert os.path.exists(ledger_disk_path)
        with open(ledger_disk_path, "r", encoding="utf-8") as f:
            disk_data = json.load(f)
            assert disk_data["entrypoints"][0]["path"] == "/status"

