"""Bounded Lean source hints and SQL lane predicates for queue selection."""
from __future__ import annotations

import re

from .memory_budget import MEMORY_TIERS


# Only these tokens can leave the normal, unquoted lexer state.
_LEAN_SPECIAL = re.compile(r"""['"«]|/-|--|!["]""")


def _mask_comments(source, *, spans=None):
    # Optional lexical boundaries for authorship comparison only.
    # The verifier always receives the original length-preserving mask.
    if ("«" in source or '#"' in source) and re.search(r"\u00ab[^\u00bb]*(?:/-|--|\x22)[^\u00bb]*\u00bb|\br#+\x22",source): raise ValueError("Ambiguous Lean lexical constructs not allowed by verification policy")
    # Defer the full character array until an actual comment is reached.
    out=None; i=0; depth=0; quoted=False
    while i<len(source):
        if not depth and not quoted:
            token = _LEAN_SPECIAL.search(source, i)
            if token is None:
                break
            i = token.start()
        if depth:
            if source.startswith("/-",i): out[i:i+2]="  "; depth+=1; i+=2; continue
            if source.startswith("-/",i):
                out[i:i+2]="  "; depth-=1; i+=2
                if not depth and spans is not None: spans.append((start, i, False))
                continue
            if source[i]!="\n":out[i]=" "
        elif quoted:
            if source[i]=="\\":i+=2;continue
            if source[i]=='"':
                quoted=False
                if spans is not None: spans.append((start, i+1, True))
        elif source[i]=="'" and (i==0 or not (source[i-1].isalnum() or source[i-1] in "_'")):
            # Lean apostrophe suffixes are identifiers; standalone apostrophes
            # must be complete character tokens, not string delimiters.
            j=i+1
            if j<len(source) and source[j]=="\\":
                j+=1
                if j<len(source) and source[j]=="u" and source[j+1:j+2]=="{":
                    end=source.find("}",j+2)
                    if end<0:raise ValueError("Invalid Lean character escape")
                    j=end+1
                elif j<len(source) and source[j]=="u" and re.fullmatch(r"[0-9a-fA-F]{4}",source[j+1:j+5]):j+=5
                elif j<len(source) and source[j]=="x":j+=3
                else:j+=1
            else:j+=1
            if j>=len(source) or source[j]!="'":raise ValueError("Ambiguous Lean character literal")
            if spans is not None: spans.append((i, j+1, True))
            i=j+1;continue
        elif spans is not None and source[i]=="«":
            end=source.find("»",i+1)
            if end<0:raise ValueError("Unterminated quoted identifier")
            spans.append((i, end+1, True))
            i=end+1;continue
        elif source.startswith('!"',i):raise ValueError("Interpolated Lean strings are not permitted")
        elif source[i]=='"':start=i;quoted=True
        elif source.startswith("/-",i):
            if out is None:out=list(source)
            start=i;out[i:i+2]="  ";depth=1;i+=2;continue
        elif source.startswith("--",i):
            start=i
            end=source.find("\n", i)
            i=len(source) if end<0 else end
            if out is None:out=list(source)
            out[start:i]=" "*(i-start)
            if spans is not None: spans.append((start, i, False))
            continue
        i+=1
    if depth or quoted:raise ValueError("Unterminated Lean comment or string")
    return source if out is None else "".join(out)


def initial_memory_tier(source, resource_filter, *,
                        mask_comments=_mask_comments, tiers=MEMORY_TIERS):
    """A scheduling hint only. Keep the light lane and parallel cap unchanged."""
    # Placement must never reduce the estimated requirement. The light
    # selector excludes higher tiers before taking ownership of a job.
    # Consider only complete import lines at the head of the source. Ambiguous
    # or truncated input falls back to the ordinary tier escalation path.
    try:
        prefix = source[:8192]
        if len(source) > len(prefix):
            prefix = prefix.rpartition("\n")[0]
        for line in mask_comments(prefix).splitlines():
            parts = line.split()
            if not parts:
                continue
            if parts[0] != "import":
                break
            if "Mathlib" in parts[1:]:
                return tiers[1]
    except ValueError:
        pass
    return tiers[0]


def install_tier_hint(conn, *, classify=initial_memory_tier):
    # Bound parsing even on large drafts. Read one extra character to retain
    # the classifier's incomplete-line rule. Never execute candidate text.
    conn.create_function("lean_initial_mb", 1,
        lambda prefix: classify(prefix, None) if isinstance(prefix, str) else 8192,
        deterministic=True)


# Both the idle hint and the transactional selector use the same tier.
# A ceiling filters candidates only. It never changes a retry's assigned RAM.
_VERIFY_MB = """COALESCE(e.memory_mb,
    json_extract(CASE WHEN json_valid(r.diagnostics_json)
        THEN r.diagnostics_json ELSE '[]' END, '$[#-1].next_memory_mb'),
    (SELECT lean_initial_mb(substr(content,1,8193)) FROM artifacts
     WHERE artifact_id=j.artifact_id))"""
_PRECHECK_MB = "COALESCE(e.memory_mb,r.memory_mb,lean_initial_mb(substr(a.content,1,8193)))"


def selection_filter(kind, lane, ceiling):
    if lane not in (None, "normal", "exclusive", "light"):
        raise ValueError("Invalid resource filter")
    terms = []
    if lane == "exclusive":
        terms.append("e.memory_mb IS NOT NULL")
    elif lane in ("normal", "light"):
        terms.append("e.memory_mb IS NULL")
    if lane == "light":
        ceiling = 4096
    if ceiling is not None:
        if ceiling not in (4096, 8192, 12288):
            raise ValueError("Invalid selection ceiling")
        tier = _VERIFY_MB if kind == "verify" else _PRECHECK_MB
        terms.append(tier + ("=4096" if ceiling == 4096 else "<=" + str(int(ceiling))))
    return " AND ".join(terms) or "1"
