"""Next planning only. All authority and snapshot checks stay at the writer."""
from collections import deque
from contextlib import contextmanager
from contextvars import ContextVar
import math
import time
from threading import Lock

from .models import ConflictError

# A safety ceiling for one intent. Unverified routes retain the SDK limit.
CEILING = 300
SDK_DEFAULT = 60
_scope = ContextVar("next_ingress", default=None)
_tail = deque(maxlen=32)
_lock = Lock()


@contextmanager
def ingress(meta, limit_ms=SDK_DEFAULT * 1000):
    """Accept only a *shorter* remaining allowance from the trusted local hop."""
    if type(limit_ms) is not int or not 0 < limit_ms <= CEILING * 1000:
        raise ConflictError("NEXT_PREPARE_BUDGET: invalid transport limit")
    now = time.monotonic()
    remaining = limit_ms
    stamp = meta.get("another/next_until_ms") if isinstance(meta, dict) else None
    if stamp is not None:
        if type(stamp) is not int or not 0 < stamp < 2**53:
            raise ConflictError("NEXT_PREPARE_BUDGET: invalid transport deadline")
        remaining = min(limit_ms, stamp - math.ceil(time.time() * 1000))
    else:
        remaining = min(limit_ms, SDK_DEFAULT * 1000)
    if remaining <= 0:
        raise ConflictError("NEXT_PREPARE_BUDGET: transport expired")
    token = _scope.set(now + remaining / 1000)
    try:
        yield
    finally:
        _scope.reset(token)


def record_tail(seconds):
    # No actor or work identity, never shared authority. Includes commit.
    if math.isfinite(seconds) and seconds >= 0:
        with _lock:
            _tail.append(seconds)


class Window:
    def __init__(self, started):
        outer = _scope.get()
        self.end = min(started + CEILING, outer if outer is not None else started + SDK_DEFAULT)
        with _lock:
            samples = sorted(_tail)
        # Bootstrap with previous observed slow commits plus reply margin.
        # Reserve a high observed tail once available, never budget a full
        # response by stacking quantiles from different calls.
        # One anomalous completed call must not consume a later worker's
        # entire window. The independent transport deadline is never raised.
        tail = samples[math.ceil(.95 * len(samples))-1] if samples else 0
        self.reserve = max(8.0, min((self.end-started)/2, tail + 1.0))
        self.deadline = self.end - self.reserve
        self.since = started

    def begin_pass(self):
        self.since = time.monotonic()

    def publish_count(self, rows, now):
        # Reserve another observed pass. Weight the optional prefix by the
        # same payload and dependency units used in NextWarm.
        elapsed = now - self.since
        left = self.deadline - now
        if left <= elapsed or not rows:
            return 0
        if elapsed <= 0 or left >= 2 * elapsed:
            return len(rows)
        sizes = [len(row[3].encode()) + sum(len(x.encode())+64 for x in (*row[4],*row[5])) for row in rows]
        allowance = sum(sizes) * (left-elapsed) / elapsed
        for i, size in enumerate(sizes):
            allowance -= size
            if allowance < 0:
                return i
        return len(rows)
