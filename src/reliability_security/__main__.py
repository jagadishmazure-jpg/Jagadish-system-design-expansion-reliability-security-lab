from .core import (Bulkhead, CircuitBreaker, PermanentError, Saga, TokenBucket,
                   TransientError, call_with_timeout, hash_password, health,
                   issue_token, load_shed, retry, valet_grant, verify_password,
                   verify_token)

# Timeout: never wait forever.
try:
    call_with_timeout(lambda: "ok", timeout_s=2.0, simulated_latency_s=9.0)
except TransientError as e:
    print("timeout:", e)
print("fast call:", call_with_timeout(lambda: "ok", 2.0, 0.3))

# Retry: transient failures, growing jittered waits.
calls = {"n": 0}
def flaky(attempt):
    calls["n"] += 1
    if attempt < 3:
        raise TransientError("503")
    return "done"
print("retry result:", retry(flaky, idempotent=True))

# Circuit breaker: opens after failures, half-open probe recovers.
cb = CircuitBreaker(failure_threshold=2, reset_after_s=30)
def down():
    raise TransientError("downstream down")
for i in range(2):
    try:
        cb.call(down, now=float(i))
    except TransientError:
        pass
print("breaker state after failures:", cb.state)
print("open breaker fallback:", cb.call(lambda: "x", now=5.0, fallback=lambda: "cached"))
print("half-open probe:", cb.call(lambda: "recovered", now=40.0), "state:", cb.state)

# Bulkhead: recommendations pool full, payments untouched.
bh = Bulkhead({"recommendations": 2, "payments": 2})
print("bulkhead:", [bh.acquire("recommendations") for _ in range(3)],
      "payments still free:", bh.acquire("payments"))

# Token bucket throttling.
tb = TokenBucket(capacity=3, refill_per_s=1.0)
print("token bucket at t=0:", [tb.allow(0.0) for _ in range(4)],
      "| at t=2:", tb.allow(2.0))

# Load shedding + compensating transaction.
kept, dropped = load_shed(
    [{"name": "checkout", "priority": 0}, {"name": "recommendations", "priority": 5},
     {"name": "search", "priority": 1}], capacity=2)
print("load shed kept:", [r["name"] for r in kept], "dropped:", [r["name"] for r in dropped])

saga = Saga()
saga.add("reserve-stock", lambda: None, lambda: None)
saga.add("charge-card", lambda: None, lambda: None)
def fail():
    raise RuntimeError("carrier rejected")
saga.add("book-shipping", fail, lambda: None)
print("saga ok:", saga.run(), "log:", saga.log)

# Health checks with cascade guard.
print("health:", health({"database": False, "cache": True}))

# Security: salted slow hash, signed token, least privilege.
salt, digest = hash_password("correct horse", salt=b"0123456789abcdef")
print("password verify ok:", verify_password("correct horse", salt, digest),
      "| wrong:", verify_password("wrong", salt, digest))
secret = b"demo-secret-not-for-production"
token = issue_token(secret, "learner-1", ["read:orders"], ttl_s=300, now=1000.0)
print("token payload:", verify_token(secret, token, "read:orders", now=1100.0))
print("valet grant:", valet_grant("write", "uploads/report.pdf"))
