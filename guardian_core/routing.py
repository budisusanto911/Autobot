"""Model selection and observation for one operator-configured provider."""
from __future__ import annotations

from dataclasses import asdict, dataclass, replace
import math
import re
import threading
import time


@dataclass(frozen=True)
class Routes:
    primary: str
    reasoning: str = ""
    fallback: str = ""
    reviewer: str = ""
    threshold: int = 80
    offline: bool = False

    def choose(self, score: int) -> list[str]:
        if self.offline:
            return []
        first = self.reasoning if self.reasoning and score >= self.threshold else self.primary
        return list(dict.fromkeys(name for name in (first, self.fallback) if name))


class ModelRouter:
    """Each job takes an immutable snapshot. API changes cannot alter endpoints or keys."""

    def __init__(self, primary: str, models: list[str], defaults: dict, timeout: float):
        self.models = tuple(dict.fromkeys([m for m in [primary, *models] if m]))
        if len(self.models) > 32 or any(not re.fullmatch(r"[\w.:/@+-]{1,160}", m) for m in self.models):
            raise ValueError("Expected up to 32 model IDs without whitespace or special URL parameters")
        if not 0 < timeout <= 60:
            raise ValueError("LLM timeout must be in (0, 60] seconds")
        self.timeout = timeout
        self.lock = threading.RLock()
        self.routes = Routes(primary, offline=not bool(primary))
        self.retry_at = {m: 0.0 for m in self.models}
        self.metrics = {m: {"calls": 0, "consecutive_errors": 0, "skipped": 0, "errors": 0, "last_ms": None, "last_result": "untested",
                            "last_at": None, "mean_ms": None} for m in self.models}
        self.configure(defaults)

    def configure(self, changes: dict) -> Routes:
        with self.lock:
            if not isinstance(changes, dict) or changes.keys() - asdict(self.routes).keys():
                raise ValueError("Unsupported routing field")
            r = replace(self.routes, **changes)
            if type(r.offline) is not bool or type(r.threshold) is not int or not 0 <= r.threshold <= 100:
                raise ValueError("Expected boolean offline and integer threshold from 0 to 100")
            if not r.offline and not r.primary:
                raise ValueError("Select a primary model")
            for name in (r.primary, r.reasoning, r.fallback, r.reviewer):
                if not isinstance(name, str) or (name and name not in self.models):
                    raise ValueError("Model must be registered at startup")
            if r.fallback and r.fallback in (r.primary, r.reasoning):
                raise ValueError("Fallback must differ from primary and high-score models")
            if r.reviewer and r.reviewer in (r.primary, r.reasoning, r.fallback):
                raise ValueError("Reviewer must be a separate model")
            self.routes = r
            return r

    def ready(self, model: str) -> bool:
        with self.lock:
            if time.monotonic() < self.retry_at[model]:
                self.metrics[model]["skipped"] += 1
                return False
            return True

    def observe(self, model: str, started: float, ok: bool) -> None:
        elapsed = (time.monotonic() - started) * 1000
        with self.lock:
            metric = self.metrics[model]
            n = metric["calls"]
            metric["consecutive_errors"] = 0 if ok else metric["consecutive_errors"] + 1
            if ok:
                self.retry_at[model] = 0
            elif metric["consecutive_errors"] >= 2:
                self.retry_at[model] = time.monotonic() + 30
            metric.update(calls=n + 1, errors=metric["errors"] + int(not ok),
                          last_ms=round(elapsed, 2), last_result="ok" if ok else "error",
                          last_at=time.time(), mean_ms=((metric["mean_ms"] or 0) * n + elapsed) / (n + 1))

    def snapshot(self) -> dict:
        with self.lock:
            now = time.monotonic()
            metrics = {name: {**metric, "retry_in_sec": max(0, math.ceil(self.retry_at[name] - now))}
                       for name, metric in self.metrics.items()}
            return {"models": list(self.models), "routes": asdict(self.routes),
                    "timeout_sec": self.timeout, "metrics": metrics}
