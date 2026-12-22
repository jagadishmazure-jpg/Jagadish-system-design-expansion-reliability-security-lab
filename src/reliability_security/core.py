"""Reliability + security patterns, offline teaching simulation.

Stdlib only. Fictional data (NorthHarvest). Nothing deployed.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import random
import time


class ReliabilityError(Exception):
    pass


class TransientError(Exception):
    """An error that may go away (network blip, 503)."""


class PermanentError(Exception):
    """An error that will not go away by retrying (bad password, 400)."""


# --- Timeout + retry -----------------------------------------------------

def call_with_timeout(fn, timeout_s: float, simulated_latency_s: float):
    """Never wait forever: if the call would take longer than the limit, fail fast."""
    if simulated_latency_s > timeout_s:
        raise TransientError(f"timed out after {timeout_s}s (latency {simulated_latency_s}s)")
    return fn()


def retry(fn, *, idempotent: bool, max_attempts: int = 3, base_delay: float = 0.1,
          seed: int = 7, sleep=lambda s: None):
    """Retry only transient failures, only for idempotent work,
    with growing, jittered waits. Returns (result, attempts, delays)."""
    if not idempotent:
        raise ReliabilityError("refusing to retry a non-idempotent operation")
    rng = random.Random(seed)
    delays: list[float] = []
    for attempt in range(1, max_attempts + 1):
        try:
            return fn(attempt), attempt, delays
        except PermanentError:
            raise  # retrying cannot fix this
        except TransientError:
            if attempt == max_attempts:
                raise
            delay = base_delay * (2 ** (attempt - 1)) + rng.uniform(0, base_delay)
            delays.append(round(delay, 4))
            sleep(delay)


# --- Circuit breaker -----------------------------------------------------

class CircuitBreaker:
    """Closed -> open after N failures -> half-open probe -> closed/open."""

    def __init__(self, failure_threshold: int = 3, reset_after_s: float = 30.0):
        self.failure_threshold = failure_threshold
        self.reset_after_s = reset_after_s
        self.state = "closed"
        self.failures = 0
        self._opened_at = 0.0

    def call(self, fn, now: float | None = None, fallback=None):
        now = time.monotonic() if now is None else now
        if self.state == "open":
            if now - self._opened_at < self.reset_after_s:
                if fallback is not None:
                    return fallback()
                raise ReliabilityError("circuit open: failing fast")
            self.state = "half-open"  # let one probe through
        try:
            result = fn()
        except Exception:
            self.failures += 1
            if self.state == "half-open" or self.failures >= self.failure_threshold:
                self.state = "open"
                self._opened_at = now
            raise
        self.failures = 0
        self.state = "closed"
        return result


# --- Bulkhead + token bucket + load shedding -----------------------------

class Bulkhead:
    """Each dependency gets its own limited pool; one hang cannot sink the ship."""

    def __init__(self, pools: dict[str, int]):
        self.capacity = dict(pools)
        self.in_use = {k: 0 for k in pools}

    def acquire(self, pool: str) -> bool:
        if self.in_use[pool] >= self.capacity[pool]:
            return False
        self.in_use[pool] += 1
        return True

    def release(self, pool: str) -> None:
        self.in_use[pool] = max(0, self.in_use[pool] - 1)


class TokenBucket:
    """Tokens drip in at a steady rate; bursts spend saved tokens; empty = 429."""

    def __init__(self, capacity: int, refill_per_s: float):
        self.capacity = capacity
        self.refill_per_s = refill_per_s
        self.tokens = float(capacity)
        self._last = 0.0

    def allow(self, now: float) -> bool:
        self.tokens = min(self.capacity,
                          self.tokens + (now - self._last) * self.refill_per_s)
        self._last = now
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        return False  # caller returns HTTP 429


def load_shed(requests: list[dict], capacity: int) -> tuple[list, list]:
    """Under overload, drop low-priority work first; protect the core."""
    ordered = sorted(requests, key=lambda r: r["priority"])  # 0 = critical
    return ordered[:capacity], ordered[capacity:]


# --- Compensating transaction (saga undo) --------------------------------

class Saga:
    """Run steps; on failure, run each completed step's opposite action in reverse."""

    def __init__(self):
        self._steps: list[tuple[str, object, object]] = []
        self.log: list[str] = []

    def add(self, name: str, action, compensation) -> None:
        self._steps.append((name, action, compensation))

    def run(self) -> bool:
        done = []
        for name, action, compensation in self._steps:
            try:
                action()
                self.log.append(f"did {name}")
                done.append((name, compensation))
            except Exception:
                self.log.append(f"failed {name}")
                for done_name, undo in reversed(done):
                    undo()
                    self.log.append(f"undid {done_name}")
                return False
        return True


# --- Health checks --------------------------------------------------------

def health(deep_checks: dict[str, bool], *, cascade_guard: bool = True) -> dict:
    """Shallow = process is up. Deep = dependencies OK.

    Cascade guard: a shared dependency blip must not mark every instance
    unhealthy at once and empty the load balancer.
    """
    shallow = True
    deep_ok = all(deep_checks.values())
    if deep_ok:
        return {"status": "healthy", "shallow": shallow, "deep": True}
    if cascade_guard:
        return {"status": "degraded-but-serving", "shallow": shallow, "deep": False}
    return {"status": "unhealthy", "shallow": shallow, "deep": False}


# --- Security: passwords, tokens, least privilege ------------------------

def hash_password(password: str, salt: bytes | None = None,
                  iterations: int = 120_000) -> tuple[bytes, bytes]:
    """Salted, deliberately slow one-way hash. Never store the password."""
    salt = os.urandom(16) if salt is None else salt
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return salt, digest


def verify_password(password: str, salt: bytes, digest: bytes,
                    iterations: int = 120_000) -> bool:
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return hmac.compare_digest(candidate, digest)


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def issue_token(secret: bytes, subject: str, scopes: list[str],
                ttl_s: int = 300, now: float | None = None) -> str:
    """Signed (not hidden) short-lived token, JWT-style."""
    now = time.time() if now is None else now
    payload = {"sub": subject, "scopes": scopes, "exp": now + ttl_s}
    body = _b64(json.dumps(payload, sort_keys=True).encode())
    sig = _b64(hmac.new(secret, body.encode(), hashlib.sha256).digest())
    return f"{body}.{sig}"


def verify_token(secret: bytes, token: str, required_scope: str,
                 now: float | None = None) -> dict:
    """Authentication (who) + authorization (allowed to do what)."""
    now = time.time() if now is None else now
    try:
        body, sig = token.split(".")
    except ValueError:
        raise ReliabilityError("malformed token")
    expected = _b64(hmac.new(secret, body.encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(sig, expected):
        raise ReliabilityError("bad signature")
    payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    if payload["exp"] < now:
        raise ReliabilityError("token expired")
    if required_scope not in payload["scopes"]:
        raise ReliabilityError(f"scope {required_scope} not granted (least privilege)")
    return payload


def valet_grant(action: str, resource: str, ttl_s: int = 300) -> dict:
    """One action, one resource, a few minutes: least privilege in one object."""
    if action not in ("read", "write"):
        raise ReliabilityError("valet grant allows exactly one simple action")
    return {"action": action, "resource": resource, "ttl_s": ttl_s,
            "scope": f"{action}:{resource}"}
