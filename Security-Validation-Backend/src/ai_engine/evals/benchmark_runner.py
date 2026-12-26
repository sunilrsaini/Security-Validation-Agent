"""
Benchmark Evaluation Runner for Sentinel Security Agent Harness.
Executes the golden benchmark dataset through the detection engines and calculates
precision, recall, F1 score, and false-positive rates.
"""

import os
import tempfile
import asyncio
from datetime import datetime, timezone
from typing import Dict, Any, List

from src.ai_engine.evals.benchmark_dataset import GOLDEN_BENCHMARK_CASES
from src.ai_engine.tools.scanner_tools import (
    execute_sast_scan,
    execute_secrets_scan,
    execute_iac_scan,
    execute_sca_scan,
)


async def run_benchmark_evaluations() -> Dict[str, Any]:
    """
    Runs the full evaluation benchmark suite against the agent harness.
    Returns metrics, precision, recall, F1, and detailed per-case results.
    """
    tp = 0  # True Positives: Vulnerable code correctly flagged
    fp = 0  # False Positives: Safe code incorrectly flagged
    tn = 0  # True Negatives: Safe code correctly passed
    fn = 0  # False Negatives: Vulnerable code missed

    case_results: List[Dict[str, Any]] = []

    for case in GOLDEN_BENCHMARK_CASES:
        category = case["category"]
        code = case["code_snippet"]
        is_vuln = case["is_vulnerable"]

        # Run scanner in ephemeral isolated temp directory
        with tempfile.TemporaryDirectory() as temp_dir:
            file_name = "app.py" if category in ("SAST", "SECRETS") else "main.tf" if category == "IAC" else "requirements.txt"
            target_path = os.path.join(temp_dir, file_name)
            with open(target_path, "w", encoding="utf-8") as f:
                f.write(code)

            findings: List[Dict[str, Any]] = []
            if category == "SAST":
                findings = await execute_sast_scan(temp_dir)
            elif category == "SECRETS":
                findings = await execute_secrets_scan(temp_dir)
            elif category == "IAC":
                findings = await execute_iac_scan(temp_dir)
            elif category == "SCA":
                findings = await execute_sca_scan(temp_dir)

            detected = len(findings) > 0

            # Classification logic
            if is_vuln and detected:
                status = "TRUE_POSITIVE"
                tp += 1
            elif not is_vuln and not detected:
                status = "TRUE_NEGATIVE"
                tn += 1
            elif not is_vuln and detected:
                status = "FALSE_POSITIVE"
                fp += 1
            else:
                status = "FALSE_NEGATIVE"
                fn += 1

            case_results.append({
                "case_id": case["id"],
                "category": category,
                "title": case["title"],
                "expected_vulnerable": is_vuln,
                "detected": detected,
                "classification": status,
                "findings_count": len(findings),
                "findings": [f.get("title") for f in findings],
            })

    total_cases = len(GOLDEN_BENCHMARK_CASES)
    precision = (tp / (tp + fp)) if (tp + fp) > 0 else 1.0
    recall = (tp / (tp + fn)) if (tp + fn) > 0 else 1.0
    f1_score = (2 * (precision * recall) / (precision + recall)) if (precision + recall) > 0 else 0.0
    accuracy = ((tp + tn) / total_cases) if total_cases > 0 else 1.0
    false_positive_rate = (fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "total_cases_evaluated": total_cases,
        "metrics": {
            "true_positives": tp,
            "true_negatives": tn,
            "false_positives": fp,
            "false_negatives": fn,
            "precision": round(precision, 4),
            "precision_percent": f"{precision * 100:.1f}%",
            "recall": round(recall, 4),
            "recall_percent": f"{recall * 100:.1f}%",
            "f1_score": round(f1_score, 4),
            "accuracy": round(accuracy, 4),
            "accuracy_percent": f"{accuracy * 100:.1f}%",
            "false_positive_rate": round(false_positive_rate, 4),
            "false_positive_rate_percent": f"{false_positive_rate * 100:.1f}%",
        },
        "quality_gate_passed": precision >= 0.85 and recall >= 0.80 and fp == 0,
        "detailed_results": case_results,
    }
