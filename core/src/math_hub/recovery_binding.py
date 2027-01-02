"""Private receipt consistency. Detect accidental mix-ups, not a signature."""
import json
from .db import canonical_json, sha256_text
from .models import ConflictError

_OPERATIONS = ("commit_result", "propose_claim", "next_research_problem/v1")


def pack(key, operation, actor, request_hash, result):
    data = {"request_hash": request_hash, "result": result}
    if operation in _OPERATIONS:
        data["format"] = 1
        data["binding"] = sha256_text(canonical_json(
            ["another-receipt-v1", operation, actor, key, request_hash, result]))
    return canonical_json(data)


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ConflictError("Ambiguous receipt")
    return obj


def unpack(raw, key, operation, actor):
    try:
        obj = json.loads(raw, object_pairs_hook=_unique)
        if type(obj) is dict and set(obj) == {"request_hash","result"}:
            return obj, False
        if (type(obj) is dict and operation in _OPERATIONS
                and canonical_json(obj) == pack(key, operation, actor, obj["request_hash"], obj["result"])):
            return obj, True
    except (ValueError, KeyError, TypeError, RecursionError):
        pass
    raise ConflictError("Receipt binding mismatch")
