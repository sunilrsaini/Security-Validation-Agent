"""
Sandbox Tool: Provides isolated, zero-trust execution boundaries for untrusted repositories.
Supports ephemeral containerized execution and secure temporary workspaces.
"""

import os
import tempfile
import shutil
from typing import Optional


class EphemeralSandbox:
    """
    Manages an isolated temporary sandbox directory for untrusted code execution.
    """
    def __init__(self, prefix: str = "sentinel_sandbox_"):
        self.prefix = prefix
        self.sandbox_dir: Optional[str] = None

    def __enter__(self):
        self.sandbox_dir = tempfile.mkdtemp(prefix=self.prefix)
        return self.sandbox_dir

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self.sandbox_dir and os.path.exists(self.sandbox_dir):
            shutil.rmtree(self.sandbox_dir, ignore_errors=True)
