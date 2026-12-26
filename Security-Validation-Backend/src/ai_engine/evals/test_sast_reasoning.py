"""
Automated Pytest Suite for Sentinel Security Agent Harness Quality Gate.
Evaluates precision, recall, F1-score, and false-positive rates against the golden benchmark.
"""

import pytest
from src.ai_engine.evals.benchmark_runner import run_benchmark_evaluations


@pytest.mark.asyncio
async def test_agent_harness_benchmark_quality_gate():
    """
    Executes the golden benchmark evaluation suite.
    Enforces that precision >= 90%, recall >= 85%, and false positive rate <= 5%.
    """
    results = await run_benchmark_evaluations()
    metrics = results["metrics"]

    print("\n=== BENCHMARK METRICS ===")
    print(f"Precision: {metrics['precision_percent']}")
    print(f"Recall: {metrics['recall_percent']}")
    print(f"Accuracy: {metrics['accuracy_percent']}")
    print(f"False Positive Rate: {metrics['false_positive_rate_percent']}")

    assert metrics["precision"] >= 0.90, f"Precision below 90%: {metrics['precision_percent']}"
    assert metrics["recall"] >= 0.85, f"Recall below 85%: {metrics['recall_percent']}"
    assert metrics["false_positive_rate"] <= 0.05, f"False positive rate exceeded: {metrics['false_positive_rate_percent']}"
    assert results["quality_gate_passed"] is True, "Benchmark quality gate did not pass"
