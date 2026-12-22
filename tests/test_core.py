import pytest

from reliability_security.core import (Bulkhead, CircuitBreaker, PermanentError,
                                       ReliabilityError, Saga, TokenBucket,
                                       TransientError, call_with_timeout,
                                       hash_password, health, issue_token,
                                       load_shed, retry, valet_grant,
                                       verify_password, verify_token)


def test_timeout_fails_fast():
    with pytest.raises(TransientError):
        call_with_timeout(lambda: "ok", 2.0, 9.0)
    assert call_with_timeout(lambda: "ok", 2.0, 0.1) == "ok"


def test_retry_transient_then_success_with_growing_delays():
    def flaky(attempt):
        if attempt < 3:
            raise TransientError("503")
        return "done"
    result, attempts, delays = retry(flaky, idempotent=True)
    assert (result, attempts) == ("done", 3)
    assert len(delays) == 2 and delays[1] > delays[0] - 0.1


def test_retry_refuses_non_idempotent():
    with pytest.raises(ReliabilityError):
        retry(lambda a: "x", idempotent=False)


def test_retry_never_retries_permanent_error():
    calls = {"n": 0}
    def bad(attempt):
        calls["n"] += 1
        raise PermanentError("wrong password")
    with pytest.raises(PermanentError):
        retry(bad, idempotent=True)
    assert calls["n"] == 1


def test_circuit_breaker_opens_and_recovers():
    cb = CircuitBreaker(failure_threshold=2, reset_after_s=30)
    for i in range(2):
        with pytest.raises(TransientError):
            cb.call(lambda: (_ for _ in ()).throw(TransientError("down")), now=float(i))
    assert cb.state == "open"
    with pytest.raises(ReliabilityError):
        cb.call(lambda: "x", now=5.0)
    assert cb.call(lambda: "ok", now=40.0) == "ok"
    assert cb.state == "closed"


def test_circuit_breaker_fallback_and_half_open_failure():
    cb = CircuitBreaker(failure_threshold=1, reset_after_s=10)
    with pytest.raises(TransientError):
        cb.call(lambda: (_ for _ in ()).throw(TransientError("down")), now=0.0)
    assert cb.call(lambda: "x", now=1.0, fallback=lambda: "cached") == "cached"
    with pytest.raises(TransientError):
        cb.call(lambda: (_ for _ in ()).throw(TransientError("still down")), now=20.0)
    assert cb.state == "open"


def test_bulkhead_isolates_dependencies():
    bh = Bulkhead({"recommendations": 1, "payments": 1})
    assert bh.acquire("recommendations") is True
    assert bh.acquire("recommendations") is False
    assert bh.acquire("payments") is True
    bh.release("recommendations")
    assert bh.acquire("recommendations") is True


def test_token_bucket_burst_then_429_then_refill():
    tb = TokenBucket(capacity=3, refill_per_s=1.0)
    assert [tb.allow(0.0) for _ in range(4)] == [True, True, True, False]
    assert tb.allow(2.0) is True


def test_load_shed_protects_core():
    kept, dropped = load_shed(
        [{"name": "checkout", "priority": 0},
         {"name": "recommendations", "priority": 5}], capacity=1)
    assert [r["name"] for r in kept] == ["checkout"]
    assert [r["name"] for r in dropped] == ["recommendations"]


def test_saga_compensates_in_reverse():
    saga = Saga()
    saga.add("a", lambda: None, lambda: None)
    saga.add("b", lambda: None, lambda: None)
    saga.add("c", lambda: (_ for _ in ()).throw(RuntimeError("x")), lambda: None)
    assert saga.run() is False
    assert saga.log == ["did a", "did b", "failed c", "undid b", "undid a"]


def test_health_cascade_guard():
    assert health({"db": True})["status"] == "healthy"
    assert health({"db": False})["status"] == "degraded-but-serving"
    assert health({"db": False}, cascade_guard=False)["status"] == "unhealthy"


def test_password_salted_hash_verify():
    salt1, d1 = hash_password("pw", salt=b"0123456789abcdef")
    salt2, d2 = hash_password("pw", salt=b"fedcba9876543210")
    assert d1 != d2  # same password, different salt, different hash
    assert verify_password("pw", salt1, d1)
    assert not verify_password("nope", salt1, d1)


def test_token_scope_expiry_and_tamper():
    secret = b"test-secret"
    token = issue_token(secret, "learner-1", ["read:orders"], ttl_s=300, now=1000.0)
    assert verify_token(secret, token, "read:orders", now=1100.0)["sub"] == "learner-1"
    with pytest.raises(ReliabilityError):
        verify_token(secret, token, "write:orders", now=1100.0)
    with pytest.raises(ReliabilityError):
        verify_token(secret, token, "read:orders", now=2000.0)
    with pytest.raises(ReliabilityError):
        verify_token(secret, token[:-2] + "xx", "read:orders", now=1100.0)


def test_valet_grant_least_privilege():
    g = valet_grant("write", "uploads/a.pdf")
    assert g["scope"] == "write:uploads/a.pdf" and g["ttl_s"] == 300
    with pytest.raises(ReliabilityError):
        valet_grant("admin", "everything")
