"""Run with python -m benchmarks.autobot_queue. Uses a local fake model with fixed delay."""
import json
import time
from unittest.mock import patch
import os

from guardian_core.autobot import AutobotBrain
from guardian_core.models import SecurityEvent
from guardian_core.policy import PolicyStore


def run(workers: int, jobs: int = 40, delay: float = 0.025) -> dict:
    def fake_llm(system: str, prompt: str) -> str:
        time.sleep(delay)
        return '{"verdict":"benign","confidence":90}'

    with patch.dict(os.environ, {}, clear=True):
        brain = AutobotBrain(PolicyStore(), llm_fn=fake_llm, workers=workers)
    brain.start()
    try:
        start = time.monotonic()
        for i in range(jobs):
            event = SecurityEvent(str(i), time.time(), "benchmark", "synthetic", "low", 50,
                                  "", "", "127.0.0.1", "sample", "GET", "/catalog", "Local fixture")
            if not brain.submit_anomaly(event, None, [], []):
                raise RuntimeError("Queue rejected a job")
        if not brain.flush(timeout=15):
            raise RuntimeError("Queue did not drain")
        elapsed = time.monotonic() - start
        result = brain.status_snapshot()
        if result["stats"]["jobs_failed"] or result["stats"]["llm_fallbacks"] or result["stats"]["llm_calls"] != jobs:
            raise RuntimeError("Fixture did not complete successfully")
        return {"workers": workers, "jobs": jobs, "simulated_delay_ms": delay * 1000,
                "batch_ms": round(elapsed * 1000, 1), "jobs_per_second": round(jobs / elapsed, 1),
                "analysis_p95_ms": result["latency_ms"]["p95"]}
    finally:
        brain.stop()


if __name__ == "__main__":
    print(json.dumps([run(1), run(4)], indent=2))
