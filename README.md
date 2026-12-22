# System Design Expansion Part 13 - Reliability and Security

By Aventure Cloud

Timeouts, safe retries, circuit breaker, bulkheads, token-bucket throttling, load shedding, compensating saga, guarded health checks, salted password hashing, scoped signed tokens and valet grants for NorthHarvest (fictional).

Fictional data only: NorthHarvest, example names and numbers.
Offline, standard-library-only Python. No API keys, no cloud resources,
nothing deployed. This is a teaching simulation, not production code.

## Run

```bash
PYTHONPATH=src python3 -m reliability_security   # demo
python3 eval_gate.py              # eval gate (bypass + reject cases)
python3 -m pytest -q              # 14 tests
```

## Demo output (real run)

```text
timeout: timed out after 2.0s (latency 9.0s)
fast call: ok
retry result: ('done', 3, [0.1324, 0.2151])
breaker state after failures: open
open breaker fallback: cached
half-open probe: recovered state: closed
bulkhead: [True, True, False] payments still free: True
token bucket at t=0: [True, True, True, False] | at t=2: True
load shed kept: ['checkout', 'search'] dropped: ['recommendations']
saga ok: False log: ['did reserve-stock', 'did charge-card', 'failed book-shipping', 'undid charge-card', 'undid reserve-stock']
health: {'status': 'degraded-but-serving', 'shallow': True, 'deep': False}
password verify ok: True | wrong: False
token payload: {'exp': 1300.0, 'scopes': ['read:orders'], 'sub': 'learner-1'}
valet grant: {'action': 'write', 'resource': 'uploads/report.pdf', 'ttl_s': 300, 'scope': 'write:uploads/report.pdf'}
```

## Eval gate output (real run)

```text
PASS non-idempotent retry bypass blocked: zero attempts ran
PASS scope escalation rejected
PASS expired token rejected
PASS open circuit fails fast: downstream not hammered
EVAL GATE: PASS
```

## Key ideas

- Make failures boring: timeout, careful retry, breaker, bulkhead, throttle, shed.
- Retry only idempotent work and only transient errors, with backoff and jitter.
- Authentication is who you are; authorization is what you may do.
- Least privilege: smallest access, shortest time, for people and machines.

## Honest limits

- Simulation only: in-memory state, simulated time/latency, no network,
  no database, no deployment.
- Numbers come from the deterministic demo/tests above, not benchmarks.
- 14 self-written regression tests covering the behaviours in
  `tests/test_core.py` and the reject cases in `eval_gate.py`.

## Layout

- `src/reliability_security/core.py` - implementation
- `src/reliability_security/__main__.py` - demo (`python -m reliability_security`)
- `tests/test_core.py` - pytest suite
- `eval_gate.py` - gate script, exits non-zero on any failed check
- `knowledge/notes.md` - short knowledge notes
