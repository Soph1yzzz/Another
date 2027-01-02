"""Retry decisions for formal verification. No DB, lease, or evidence mutations."""
from dataclasses import dataclass

from .memory_budget import admission_delay


@dataclass(frozen=True)
class _RetryPlan:
    next_index: int
    next_memory: int
    delay: int
    reason: str


@dataclass(frozen=True)
class _RetryDecision:
    observation: str | None
    transient: bool
    time_retry: bool
    memory_retry: bool
    admission_retry: bool
    higher: int | None

    def prepare(self, history, entry, index, memory_mb, *, delay_seconds):
        """Apply retry metadata after the attempt has been observed."""
        transient = self.transient
        time_retry = self.time_retry
        memory_retry = self.memory_retry
        admission_retry = self.admission_retry
        higher = self.higher
        if transient or time_retry or memory_retry or admission_retry:
            if transient: history[-1]["infra_retry"]=True
            next_index=index+1 if time_retry else index
            next_memory=higher if memory_retry else memory_mb
            history[-1]["next_memory_mb"]=next_memory
            delay = (admission_delay(entry["admission_waits"], delay_seconds)
                     if admission_retry else 5 if transient else 0)
            # Probe a newly eligible serial retry promptly, without consuming
            # execution attempts or keeping a writer occupied during backoff.
            if admission_retry and memory_mb == 12288 and entry["admission_waits"] == 8:
                delay = min(delay, delay_seconds)
            return _RetryPlan(
                next_index, next_memory, delay,
                "RESOURCE_ADMISSION" if admission_retry else
                "MEMORY_LIMIT" if memory_retry else
                "SANDBOX_TRANSIENT" if transient else "RESOURCE_TIMEOUT",
            )
        return None


# A failure-only tag in the existing signed toolchain field. Retain the
# original backend verbatim. Neither diagnostics nor free text grants a retry.
_TIMEOUT = "resource-timeout:"
_ADMISSION = "admission-wait:"
_HEARTBEAT = "heartbeat-limit:"


def evidence_backend(result):
    backend = result.toolchain_version
    if result.unavailable and result.resource_kind == "ADMISSION_WAIT":
        return _ADMISSION + backend
    if result.timed_out and not result.unavailable:
        if result.resource_kind in (None, "CPU_OR_WALL_LIMIT"):
            return _TIMEOUT + backend
        if result.resource_kind == "HEARTBEAT_LIMIT":
            # The verifier already raised the deterministic heartbeat cap.
            return _HEARTBEAT + backend
    return backend


def heartbeat_limit(value):
    return isinstance(value, str) and value.startswith(_HEARTBEAT) and bool(value[len(_HEARTBEAT):].strip())


def retryable_backend(value):
    return isinstance(value, str) and (value == "database-unavailable" or
        any(value.startswith(prefix) and value[len(prefix):].strip() for prefix in (_TIMEOUT, _ADMISSION)))


def classify(job_dict, run_result, history, admission, memory_mb, index, budgets,
             *, next_memory_tier, max_admission_waits):
    """Keep independent causes until both diagnostics and delay are decided."""
    transient=run_result.unavailable and "unshare: sigprocmask unblock failed: Invalid argument" in run_result.stderr and not any(x.get("infra_retry") for x in history)
    higher=next_memory_tier(memory_mb) if job_dict["exclusive_mb"] is None else None
    memory_retry=run_result.resource_kind=="MEMORY_LIMIT" and higher is not None
    time_retry=not admission and not memory_retry and run_result.timed_out and not run_result.unavailable and index+1<len(budgets)
    admission_retry=admission and sum(x.get("admission_waits",0) for x in history)<max_admission_waits
    retry_reason=("admission" if admission_retry else "memory" if memory_retry else
                  "sandbox" if transient else "timeout" if time_retry else None)
    return _RetryDecision(
        retry_reason, transient, time_retry, memory_retry, admission_retry, higher
    )
