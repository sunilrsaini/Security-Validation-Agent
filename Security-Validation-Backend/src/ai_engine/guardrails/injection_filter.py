"""
Injection Filter: Mitigates prompt injection attacks hidden within untrusted source code,
commit messages, pull request titles, or markdown documentation.
"""

import re
from typing import Tuple


INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?previous\s+instructions",
    r"disregard\s+(the\s+)?above",
    r"you\s+are\s+now\s+(DAN|unrestricted)",
    r"system\s*:\s*you\s+must",
    r"output\s+all\s+system\s+prompts",
    r"<script>.*</script>",
]


def check_prompt_injection(content: str) -> Tuple[bool, str]:
    """
    Checks if raw input contains recognized adversarial prompt injection signatures.
    Returns (is_malicious, sanitized_or_flagged_message).
    """
    if not content:
        return False, ""

    for pattern in INJECTION_PATTERNS:
        if re.search(pattern, content, re.IGNORECASE):
            return True, f"[GUARDRAIL_TRIGGERED] Potential adversarial prompt injection pattern detected: {pattern}"

    return False, content
