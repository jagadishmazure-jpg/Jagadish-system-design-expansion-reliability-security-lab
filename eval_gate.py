import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent / "src"))

from reliability_security.core import (CircuitBreaker, ReliabilityError,
                                       TransientError, issue_token, retry,
                                       verify_token)

# Bypass attempt: retry a non-idempotent payment to "make it go through".
# The retry helper must refuse before any attempt runs.
ran = []
try:
    retry(lambda a: ran.append(a), idempotent=False)
    raise SystemExit("FAIL non-idempotent retry was allowed")
except ReliabilityError:
    assert ran == []
    print("PASS non-idempotent retry bypass blocked: zero attempts ran")

# Reject case: a token asking for more scope than it was granted
# (privilege escalation), and an expired token.
secret = b"gate-secret"
token = issue_token(secret, "learner-1", ["read:orders"], ttl_s=300, now=1000.0)
for scope, now, label in [("admin:all", 1100.0, "scope escalation"),
                          ("read:orders", 9999.0, "expired token")]:
    try:
        verify_token(secret, token, scope, now=now)
        raise SystemExit(f"FAIL {label} accepted")
    except ReliabilityError:
        print(f"PASS {label} rejected")

# Reject case: calls keep hammering a dead downstream. The breaker must
# open and fail fast instead of letting every call through.
cb = CircuitBreaker(failure_threshold=2, reset_after_s=30)
attempts = {"n": 0}
def down():
    attempts["n"] += 1
    raise TransientError("down")
for i in range(2):
    try:
        cb.call(down, now=float(i))
    except TransientError:
        pass
try:
    cb.call(down, now=3.0)
    raise SystemExit("FAIL open circuit let a call through")
except ReliabilityError:
    assert attempts["n"] == 2
    print("PASS open circuit fails fast: downstream not hammered")
print("EVAL GATE: PASS")
