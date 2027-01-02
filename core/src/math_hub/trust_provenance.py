"""Author independence from immutable revision and artifact provenance."""
import json
import re
import sys
from functools import cached_property
from hashlib import sha256
from typing import NamedTuple
from unicodedata import category, normalize
from .trust_evaluation import Incomplete, WorkLimit
from .snapshot_reads import check_budget, row as _row, rows as _rows

MAX_DEPENDENCY_NODES = 4096
# A simple path cannot have more edges than distinct nodes minus one.
MAX_DEPENDENCY_DEPTH = MAX_DEPENDENCY_NODES - 1
MAX_DEPENDENCY_EDGES = 32768

# Local limit per lineage and per archive history. Charge all three to
# the enclosing evaluation too. No result escapes its transaction.
MAX_AUTHOR_UNITS = 32768


class ProvenanceError(Incomplete):
    """Only a failure local to this target, not a database or deadline error."""


class ProvenanceLimit(WorkLimit):
    """This target alone exhausted the fixed per-call author budget."""


class _Budget:
    def __init__(self, work=None):
        self.left = MAX_AUTHOR_UNITS
        self.work = work
        self.timelines = None

    def spend(self, units=1):
        check_budget()
        if self.work is not None:
            self.work.add_candidate(units)
        self.reuse(units)

    def reuse(self, units):
        # Cached work still counts towards the same per-target ceiling.
        self.left -= units
        if self.left < 0:
            raise ProvenanceLimit("Author history budget exceeded")


def _text(value):
    return " ".join(normalize("NFC", value).split())


# Only used for exclusion. A draft with unknown syntax could match any
# earlier/later formal key, but cannot establish the date of first use.
_UNKNOWN = ("unknown", b"")
_ANY_FORMAL = ("any_formal", b"")


def _keys(statement, assumptions, formal):
    # These keys can only ADD reviewer exclusions. Never use them to bind
    # proofs, resolve objections, merge identities or rewrite attribution.
    try:
        items = json.loads(assumptions)
        if not isinstance(items, list) or not all(isinstance(v, str) for v in items):
            raise ProvenanceError("Invalid author assumptions")
        natural = json.dumps([_text(statement), sorted(_text(v) for v in items)])
    except (ValueError, TypeError, RecursionError) as exc:
        raise ProvenanceError("Invalid author assumptions") from exc
    yield ("S", sha256(natural.encode()).digest())
    # _declarations yields the raw T/T2 keys before parsing a draft.
    try:
        yield from _declarations(formal)
    except _DraftError:
        yield _UNKNOWN


class _DraftError(ProvenanceError):
    """Only lexical uncertainty, never missing records or failed checks."""


def _draft_signature(raw):
    """Additional exclusion key only. Preserve literals, ignore comments, never verify."""
    if not re.search(r"\b(?:theorem|lemma)\b", raw):
        return None
    if not any(t in raw for t in (":=", "/-", "--", "-/")) and re.match(r"^\s*(theorem|lemma)\s",raw):
        return None
    # A plain single-line note without even a colon cannot contain a
    # complete signature accepted by _checker_source. Retain its raw keys.
    if re.fullmatch(r"[A-Za-z0-9]+(?:[ \t]+[A-Za-z0-9]+)*", raw.strip()):
        return None
    out, stack = [], []
    pairs = {"(":")", "[":"]", "{":"}", "⦃":"⦄", "⟨":"⟩"}
    i = depth = 0
    colon = ambiguous = declaration = False
    while i < len(raw):
        if i % 2048 == 0:
            check_budget()
        ch, token = raw[i], raw[i:i+2]
        if token == "/-":
            depth += 1
            i += 2
            continue
        if depth:
            if token == "-/":
                depth -= 1
                if not depth:
                    out.append(" ")
                i += 2
            else:
                i += 1
            continue
        if token == "--":
            end = raw.find("\n", i)
            i = len(raw) if end < 0 else end + 1
            out.append(" ")
            continue
        if ch == "«":
            end = raw.find("»", i+1)
            if end < 0 or "«" in raw[i+1:end]:
                raise _DraftError("Ambiguous quoted name")
            out.append(raw[i:end+1])
            i = end + 1
            continue
        if ch == '"':
            start = i
            i += 1
            while i < len(raw) and raw[i] != '"':
                if i % 2048 == 0:
                    check_budget()
                i += 2 if raw[i] == "\\" else 1
            if i >= len(raw):
                raise _DraftError("Unclosed draft string")
            out.append(raw[start:i+1])
            i += 1
            continue
        if ch == "»" or token == "-/":
            raise _DraftError("Unsupported draft syntax")
        if ch in pairs:
            stack.append(pairs[ch])
        elif ch in pairs.values():
            if not stack or stack.pop() != ch:
                raise _DraftError("Ambiguous draft binder")
        elif not stack and token == ":=":
            if declaration:
                if not colon or ambiguous:
                    raise _DraftError("Ambiguous draft assignment")
                break
        elif not stack and ch == ":":
            colon = True
        elif not stack and (ch.isalnum() or ch == "_"):
            end = i+1
            while end < len(raw) and (raw[end].isalnum() or raw[end] in "_'"):
                end += 1
            word = raw[i:end]
            if word in ("theorem","lemma"):
                declaration = True
            if (i == 0 or raw[i-1] != ".") and word in {"let","have","where","do","match","fun","show","suffices"}:
                ambiguous = True
            out.append(word)
            i = end
            continue
        out.append(ch)
        i += 1
    header = _text("".join(out))
    if depth or stack:
        raise _DraftError("Incomplete draft declaration")
    if not re.search(r"\b(?:theorem|lemma)\b", header):
        return None
    # Only simple module imports, attributes and visibility prefixes.
    header = re.sub(r"^(?:(?:import [\w.']+|@\[[^\[\]]+\]|private|protected|noncomputable) )+", "", header)
    if not colon or not re.match(r"^(theorem|lemma) ", header):
        raise _DraftError("Incomplete draft declaration")
    return header


def _declarations(formal):
    declaration = _text(formal)
    if declaration:
        yield from _declaration_keys(declaration)
        clean = _draft_signature(formal.replace("\r\n", "\n").replace("\r", "\n"))
        if clean and clean != declaration:
            yield from _declaration_keys(clean)


def _declaration_keys(declaration):
    # Ignore a theorem/lemma name only before an actual declaration body.
    body = re.sub(r"^(?:lemma|theorem) (?:«[^»]+»|[\w.']+) *(?=[:({\[])", "", declaration)
    yield ("T", sha256(body.encode()).digest())
    # Additional exclusion only. Cover the ASCII name grammar of
    # _checker_source, including strict implicit binders. Keep word
    # boundaries and quoted names. This is not a proof-equivalence test.
    tail = re.sub(r"^(?:lemma|theorem) (?:«[^»]+»|[A-Za-z_][A-Za-z0-9_.']*)", "", declaration)
    compact = re.sub(r"«[^«»]*»|(?<![\w']) | (?![\w'])",
                     lambda m: "" if m[0] == " " else m[0], tail)
    yield ("T2", sha256(compact.encode()).digest())


def _header(text):
    # Only collapse layout already collapsed by the verifier. Never erase
    # token boundaries or reinterpret comments, quoted names or Unicode.
    return re.sub(r"[ \t\r\n]+", " ", text).strip(" ")


def _checked_name(header):
    from .verifier import _checker_source
    match = re.match(r"^(?:theorem|lemma) ([A-Za-z_][A-Za-z_0-9.']*)", header)
    if not match or "«" in header or "»" in header:
        return None
    try:
        _checker_source(header, match[1])
    except ValueError:
        return None
    return match[1]


def _wrote_header(lines, header, expected):
    # This is evidence of writing, never of successful verification. Only
    # consume whole, unambiguous prelude lines. Never search for a substring.
    names = set(re.findall(r"[A-Za-z_][A-Za-z_0-9]*", header))
    finset = "open scoped Finset" in expected.splitlines()
    for i, line in enumerate(lines):
        plain = _header(line)
        if not plain:
            continue
        if plain == "open scoped Finset" and finset:
            finset = False
            continue
        # A deliberately small subset. No definitions, attributes, binders
        # with defaults, scoped commands, quoted names or arbitrary tactics.
        sig, sep, term = plain.partition(":=")
        if sep and term.strip() in {"trivial", "rfl", "by trivial", "by rfl", "by decide"}:
            helper = re.fullmatch(r"(?:lemma|theorem) ([A-Za-z_][A-Za-z_0-9]*) *: [A-Za-z0-9_ .()+*/=<>≤≥-]+", sig.rstrip())
            if helper and helper[1] not in names:
                names.add(helper[1])
                continue
        rest = _header("\n".join(lines[i:]))
        suffix = rest[len(header):].lstrip()
        return (rest.startswith(header) and suffix.startswith(":=")
                and suffix[2:].strip() not in ("", "by"))
    return False


def _proof_context(body, header, *, witness):
    # Parse only. No authors, evidence, ordering or eligibility in this memo.
    # The caller has already checked and charged the artifact on every use.
    from .snapshot_reads import next_rows, _parser
    scope = next_rows.get()
    cache = scope[4].parser if scope is not None else _parser.get()
    if cache is None:
        return _parse_context(body, header, witness=witness)
    memo = cache.proofs
    key = body, header, witness
    if key in memo:
        return memo[key]
    value = _parse_context(body, header, witness=witness)
    if value[0] is not None and len(memo) < 4096:
        size = 384 + sys.getsizeof(body) + sys.getsizeof(header)
        size += sys.getsizeof(value[0]) + sum(map(sys.getsizeof, value[0]))
        if cache.proof_bytes + size <= 96 * 1024 ** 2:
            memo[key] = value
            cache.proof_bytes += size
    return value


def _parse_context(body, header, *, witness):
    from .verifier import _prepare_lean
    if not witness and "import" not in body:
        return (), False
    name = _checked_name(header)
    if not name:
        return None, False
    try:
        policy, expected, _ = _prepare_lean(body, name, header, permitted_modules=None)
    except ValueError:
        return None, False
    lines = policy.splitlines()
    imports = tuple(s.strip() for s in lines if "import" in s and re.match(r"^\s*import\s", s))
    if not witness:
        return imports, False
    start = 0
    while start < len(lines) and (not lines[start].strip() or re.match(r"^\s*import\s", lines[start])):
        start += 1
    if any("import" in s and re.match(r"^\s*import\s", s) for s in lines[start:]):
        return imports, False
    return imports, _wrote_header(lines[start:], header, expected)


def _imports(body, header, *, witness=False):
    imports, written = _proof_context(body, header, witness=witness)
    return imports if not witness or written else None


def _separate_draft(conn, old, artifact, people, budget, timeline, saved, committed):
    # A request to inspect someone else's alternative is not adoption.
    # Earlier formal submissions remain evidence even if a later caller
    # reused the same submission. Never infer authorship from the requester.
    actor = old["actor_id"]
    if (not actor or not people or actor in people or artifact["actor_id"] not in people
            or old["content_hash"] == artifact["content_hash"]):
        return False
    version = old["claim_version"]
    separate = True
    budget.spend()
    for x in conn.execute("""SELECT f.*, a.problem_id AS source_problem, a.target_hash AS source_target
            FROM formalization_attempts f LEFT JOIN research_archives a USING(archive_id)
            WHERE f.formal_artifact_id=? LIMIT ?""", (old["artifact_id"], budget.left + 1)):
        budget.spend()
        when = _submitted(conn, x, old["problem_id"])
        if (x["formal_claim_id"] != old["claim_id"] or x["source_problem"] != old["problem_id"]
                or x["source_target"] != x["source_hash"]
                or x["actor_id"] not in (actor, timeline[version-1][1])
                or when <= saved or (version < len(timeline) and when >= timeline[version][0])):
            raise ProvenanceError("Inconsistent draft submission")
        if when < committed:
            separate = False
    return separate


def _first_use(conn, target, problem, committed, timeline, matches, budget, people):
    c, a = target["claim"], target["artifact"]
    try:
        refs = json.loads(c["dependencies_json"])
    except (ValueError, TypeError, RecursionError) as exc:
        raise ProvenanceError("Unknown declaration dependencies") from exc
    if not isinstance(refs, list) or not all(isinstance(ref, str) for ref in refs):
        raise ProvenanceError("Invalid declaration dependencies")
    # A historical bare edge may resolve differently at each revision.
    if any(not re.fullmatch(r"[^@]+@[1-9][0-9]*", ref) for ref in refs):
        return committed
    body = a["content"]
    budget.spend(len(body.encode()) // 4096)
    header = _header(c["formal_statement"])
    imports = _imports(body, header)
    if imports is None:
        return committed
    # With no dependencies or imports, registration itself states the
    # default context unless a prior artifact supplies contrary evidence.
    default = not refs and not imports
    first = committed
    for old in conn.execute("""SELECT artifact_id,claim_id,claim_version,actor_id,kind,
            content_hash,problem_id,length(CAST(content AS BLOB)) AS size FROM artifacts
            WHERE claim_id=? AND kind='lean_proof' AND artifact_id<>? LIMIT ?""",
            (c["claim_id"], a["artifact_id"], budget.left + 1)):
        budget.spend()
        version = old["claim_version"]
        if type(version) is not int or not 1 <= version <= len(timeline) or old["problem_id"] != problem:
            raise ProvenanceError("Invalid prior artifact")
        if version not in matches:
            continue
        stamp = _check_commit(conn, old, problem, None)
        if stamp <= timeline[version-1][0] or (version < len(timeline) and stamp >= timeline[version][0]):
            raise ProvenanceError("Artifact outside declaration revision")
        if stamp >= committed:
            continue
        previous, written = _proof_context(_proof_body(conn, old, budget), header, witness=True)
        if not written or previous != imports:
            if not refs and not imports and _separate_draft(
                    conn, old, a, people, budget, timeline, stamp, committed):
                continue
            default = False
        elif old["actor_id"] == timeline[version-1][1]:
            first = min(first, stamp)
    return timeline[min(matches)-1][0] if default else first


def _timeline(conn, claim, budget, target_version, through, *, pinned=None, formal_only=False):
    cid = claim["claim_id"]
    if type(claim["version"]) is not int or claim["version"] < 1:
        raise ProvenanceError("Invalid author history length")
    # One unit is mandatory per event. A known oversize history cannot fit.
    if claim["version"] > budget.left:
        if budget.work is not None:
            budget.work.add_candidate()
        raise ProvenanceLimit("Author history exceeds remaining local budget")
    events = conn.execute("""SELECT event_id,event_type,payload_json,problem_id,actor_id
        FROM events WHERE entity_type='claim' AND entity_id=?
        AND event_type IN ('CLAIM_PROPOSED','CONFLICT_BRANCHED','CLAIM_UPDATED')
        ORDER BY event_id""", (cid,))
    order = []
    event_authors = []
    fork = None
    end = 0
    for i, event in enumerate(events, 1):
        budget.spend()
        # Keep structural checks even for later revisions. A missing event
        # cannot be assumed to have occurred after the target.
        order.append(event["event_id"])
        event_authors.append(event["actor_id"])
        if (i <= target_version if through is None else event["event_id"] < through):
            end = i
        try:
            data = json.loads(event["payload_json"])
        except (TypeError, ValueError, RecursionError) as exc:
            raise ProvenanceError("Invalid author event") from exc
        kind = event["event_type"]
        if (event["problem_id"] != claim["problem_id"] or not isinstance(data, dict)
                or (i == 1) == (kind == "CLAIM_UPDATED")):
            raise ProvenanceError("Ambiguous author event")
        v = data.get("version", 1 if kind == "CONFLICT_BRANCHED" else None)
        if type(v) is not int or v != i:
            raise ProvenanceError("Ambiguous author version")
        if kind == "CONFLICT_BRANCHED":
            base = data.get("expected_version")
            if (not claim["parent_claim_id"] or data.get("original_claim_id") != claim["parent_claim_id"]
                    or type(base) is not int or base < 1):
                raise ProvenanceError("Invalid fork base")
            current = data.get("current_version")
            if "current_version" in data and (type(current) is not int or current < base):
                raise ProvenanceError("Invalid fork version")
            fork = (base, current)
    if not end or len(order) != claim["version"]:
        raise ProvenanceError("Incomplete author timeline")
    # Do not read, normalize or charge later text. Validate the complete
    # sequence of version numbers and actors independently of text length.
    revisions = conn.execute("""SELECT version,actor_id,
        CASE WHEN version<=? THEN statement END,
        CASE WHEN version<=? THEN assumptions_json END,
        CASE WHEN version<=? THEN formal_statement END,
        CASE WHEN version<=? THEN dependencies_json END
        FROM claim_revisions WHERE claim_id=? ORDER BY version""",
        (0 if formal_only else end,0 if formal_only else end,end,end if pinned is not None else 0,cid))
    rows = []
    matches = set()
    if pinned is not None and not isinstance(pinned["formal_statement"], str):
        raise ProvenanceError("Missing pinned declaration")
    header = _header(pinned["formal_statement"]) if pinned is not None else None
    checked = None
    count = 0
    for count, (v, actor, statement, assumptions, formal, deps) in enumerate(revisions, 1):
        check_budget()
        if count != v or not actor or count > len(order) or actor != event_authors[count-1]:
            raise ProvenanceError("Incomplete author history")
        if v > end:
            continue
        if formal_only:
            if not isinstance(formal, str):
                raise ProvenanceError("Missing declaration")
            budget.spend(len(formal.encode()) // 4096)
            rows.append((order[v-1], actor, _possible(formal)))
            continue
        texts = statement, assumptions, formal
        if not all(isinstance(s, str) for s in texts):
            raise ProvenanceError("Missing author text")
        budget.spend(sum(len(s.encode("utf-8")) for s in texts) // 4096)
        if pinned is not None:
            if not isinstance(deps, str):
                raise ProvenanceError("Missing dependency history")
            budget.spend(len(deps.encode()) // 4096)
            if v == target_version and (texts != (pinned["statement"], pinned["assumptions_json"],
                    pinned["formal_statement"]) or deps != pinned["dependencies_json"]):
                raise ProvenanceError("Mismatched pinned claim text")
            if deps == pinned["dependencies_json"]:
                if formal == pinned["formal_statement"]:
                    matches.add(v)
                elif _header(formal) == header:
                    if checked is None:
                        checked = _checked_name(header) is not None
                    if checked:
                        matches.add(v)
        keys = tuple(_keys(*texts)) if pinned is not None or through is not None or claim["parent_claim_id"] else ()
        rows.append((order[v-1], actor, keys))
    if count != len(order):
        raise ProvenanceError("Incomplete author history")
    return rows, fork, frozenset(matches)


def _lineage(conn, c, budget, version, through, *, pinned=None):
    # Share only complete source timelines inside one immutable archive scan.
    # A truncated ancestor may have a different cutoff in the next pairing.
    memo = budget.timelines
    cid = c["claim_id"]
    if memo is not None and cid in memo:
        cost, rows, fork, people, matches = memo[cid]
        if through is None or rows[-1][0] < through:
            check_budget()
            budget.reuse(cost)
            budget.work.add_candidate(len(rows) if c["parent_claim_id"] or through else len(people))
            return rows, fork, people, matches
    before = budget.left
    rows, fork, matches = _timeline(conn, c, budget, version, through, pinned=pinned)
    people = frozenset(actor for _,actor,_ in rows) if pinned is not None else None
    if memo is not None and len(rows) == c["version"]:
        memo[cid] = (before-budget.left, rows, fork, people, matches)
    return rows, fork, people, matches


def _artifact_event(conn, aid):
    events = _rows(conn, """SELECT event_id FROM events WHERE entity_type='artifact'
        AND entity_id=? AND event_type='RESULT_COMMITTED' LIMIT 2""", (aid,))
    if len(events) != 1:
        raise ProvenanceError("Ambiguous artifact order")
    return events[0]["event_id"]


def _proof_key(body, *, layout=False):
    """Only for excluding an earlier writer. Never bind or verify a proof with this."""
    from .lean_placement import _mask_comments
    if "\0" in body or "\x01" in body:
        return None
    spans = []
    try:
        _mask_comments(body, spans=spans)
    except ValueError:
        return None
    parts, literals = [], []
    offset = 0
    for start, end, literal in spans:
        parts.append(body[offset:start])
        if literal:
            literals.append(body[start:end])
        parts.append("\0" if literal else "\x01")
        offset = end
    parts.append(body[offset:])
    # Preserve nonblank line boundaries, indentation and literal contents.
    # A comment between tokens is a separator, not token concatenation.
    lines = []
    source = "".join(parts).replace("\r\n", "\n")
    for line in source.split("\n"):
        line = re.sub(r"^([ \t]*)(?:\x01[ \t]*)+", r"\1", line)
        line = line.replace("\x01", " ").rstrip(" \t")
        if line:
            text = line.lstrip(" \t")
            indent = line[:len(line) - len(text)]
            text = re.sub(r"[ \t]+", " ", text)
            # Inserting a comment next to a delimiter needs no extra
            # whitespace. Keep separators between two operators or names.
            text = re.sub(r"(?<=[()\[\]{},]) | (?=[()\[\]{},])", "", text)
            # A block comment may also touch a numeral/name and an
            # operator (1/- note -/+1). Do not join two operator fragments,
            # distinct identifiers or the contents of protected literals.
            text = re.sub(r"(?<=[\w'\0]) (?=[^\w'\0])|(?<=[^\w'\0]) (?=[\w'\0])", "", text)
            lines.append(indent + text)
    strict = "\n".join(lines), tuple(literals)
    if not layout:
        return strict
    # Supplemental, pairwise veto. Never use as an identity or take
    # transitive closure: a comment can separate or touch two symbols.
    return strict, _layout(source, proof=True)


# Preserve the split of common compounds. Other adjacent symbols may
# delimit operands. This is a veto on independence, never token identity.
_COMPOUNDS = frozenset("++ >= <= := <- -> => == != && || :: .. -- /- -/ ∃! >> <<".split())


_NEGATIVE = re.compile(r"[^\s\x01]|[\s\x01]*\d")


def _layout(source, *, proof=False):
    source = source.strip(" \t\r\n\x01") if proof else source.strip()
    if "<-" in source:
        # A tight '<-x' is also compatible with a spaced comparison.
        source = re.sub(r"<(?=-[^\s\x01])", "<\x01", source)
    first, last = source.find("|"), source.rfind("|")
    nested = first >= 0 and source.count("|") >= 4

    def gap(match):
        i, j = match.span()
        if not i or j == len(source):
            return ""
        a, b = source[i-1], source[j]
        if a == "," or b == "," or category(a) in ("Ps", "Pe") or category(b) in ("Ps", "Pe"):
            return ""
        left = a.isalnum() or a in "_'\0"
        right = b.isalnum() or b in "_'\0"
        if left and right:
            return " "
        if left != right:
            return ""
        # Keep a lone pipe operator distinct, but allow comparisons
        # adjoining an absolute value, including a < |x| > b.
        # Nested absolute values and a negative operand can look
        # like compound operators. Prefer exclusion when ambiguous.
        if a+b == "||" and nested:
            return ""
        if a+b == "<-" and _NEGATIVE.match(source, j+1):
            # Optional, not deleted: still match the previously protected
            # split when the space *after* a unary minus also changes.
            return "\x01"
        if (a+b in _COMPOUNDS or (a+b == "|>" and i-1 == first)
                or (a+b == "<|" and j == last)):
            return "\x01" if proof and "\x01" in match[0] else " "
        return ""

    return re.sub(r"[\s\x01]+" if proof else r"\s+", gap, source)


def _matches(left, right):
    (a, literals), x = left
    (b, other), y = right
    if len(literals) != len(other) or (a != b and not _same_layout(x, y)):
        return False
    # A quote can be prose even beside a declaration. A resized gap
    # cannot restore independence. Keep zero gaps distinct here when other text differs.
    return all(u == v or _SPACE.sub(" ", u) == _SPACE.sub(" ", v)
               for u, v in zip(literals, other))


def _same_layout(x, y):
    if x == y:
        return True
    if "\x01" not in x and "\x01" not in y:
        return False
    # An ambiguous gap matches either reading for this pair only.
    # Ordinary "+ +" and "++" stay distinct.
    i = j = 0
    while i < len(x) and j < len(y):
        if x[i] == y[j]:
            i += 1
            j += 1
        elif x[i] == "\x01":
            i += 1
            j += y[j] == " "
        elif y[j] == "\x01":
            j += 1
            i += x[i] == " "
        else:
            return False
    return i == len(x) and j == len(y)


def _proof_body(conn, a, budget):
    if type(a["size"]) is not int:
        raise ProvenanceError("Missing historical proof")
    budget.spend(a["size"] // 4096)
    row = _row(conn, "SELECT content FROM artifacts WHERE artifact_id=?", (a["artifact_id"],))
    if not row or not isinstance(row[0], str) or sha256(row[0].encode()).hexdigest() != a["content_hash"]:
        raise ProvenanceError("Invalid historical proof")
    return row[0]


_DECLARATION = re.compile(r"(?m)^[ \t]*(?:(?:private|protected|noncomputable) )*(?:theorem|lemma|example|def)\b")


_HEADINGS = ("", "Proof", "Proof:", "証明", "証明:", "証明：")


_SPACE = re.compile(r"\s+")


class _Manuscript:
    """Lazy, local to one authors() call. No persistent content or identity."""
    def __init__(self, body, lean):
        self.body = body
        self.plain = body.replace("\r\n", "\n").strip()
        self.lean = lean

    @cached_property
    def compact(self):
        # A recusal signal only. Never use this as content or proof identity.
        return "".join(self.plain.split())

    @cached_property
    def notes(self):
        # Keep the first marker when an inline note becomes a new line.
        # Also compare without it if it starts a line or follows a heading.
        if "--" not in self.plain:
            return (self.plain,)
        head, _, tail = "\n".join(self.plain.splitlines()).partition("--")
        tail = re.sub(r"(?m)^[^\S\n]*--", "", tail)
        marked = (head + " -- " + tail).strip()
        if not head.rpartition("\n")[2].strip() or _layout(head) in _HEADINGS:
            return marked, (head + " " + tail).strip()
        return (marked,)

    @cached_property
    def proof(self):
        return _proof_key(self.body, layout=True)

    @cached_property
    def declaration(self):
        if ":=" not in self.body or not self.proof:
            return False
        # Check outside comments and protected literals, even for free kinds.
        masked = self.proof[0][0]
        return ":=" in masked and bool(_DECLARATION.search(masked))

    @cached_property
    def note_keys(self):
        return frozenset(self.compact if a is self.plain else "".join(a.split())
                         for a in self.notes)

    def shares_work(self, prior):
        # Reformatting the entire manuscript cannot establish independence.
        if self.plain == prior.plain or self.compact == prior.compact:
            return True
        if self.lean or prior.lean or (self.declaration and prior.declaration):
            if self.proof is not None and prior.proof is not None:
                note = (prior.lean and not self.lean
                        and "--" in self.body and "--" in prior.body
                        and (self.proof[0][0].strip() in _HEADINGS
                             or prior.proof[0][0].strip() in _HEADINGS))
                if not note and _matches(self.proof, prior.proof):
                    return True
            elif self.lean and prior.lean:
                return True  # Unknown Lean cannot clear this writer.
        return ("--" in self.plain or "--" in prior.plain) and not self.note_keys.isdisjoint(prior.note_keys)


def _proof_writers(conn, cid, problem, artifact, out, budget, target):
    from .auto_lean import KINDS
    lean = artifact["kind"] in KINDS
    # authors already checked identical same-kind artifacts. Retain the
    # extra event validation for Lean, without double billing plain copies.
    for old in conn.execute("""SELECT artifact_id,claim_id,claim_version,actor_id,kind,
            content_hash,problem_id,length(CAST(content AS BLOB)) AS size FROM artifacts
            WHERE claim_id=? AND actor_id IS NOT ?
              AND (? OR kind IS NOT ? OR content_hash IS NOT ?) LIMIT ?""",
            (cid, artifact["actor_id"], lean, artifact["kind"], artifact["content_hash"], budget.left + 1)):
        budget.spend()
        if old["actor_id"] in out:
            continue
        if not old["actor_id"] or old["problem_id"] != problem:
            raise ProvenanceError("Invalid prior proof writer")
        if target is None:
            target = _check_commit(conn, artifact, problem, None), None
        if _check_commit(conn, old, problem, None) >= target[0]:
            continue
        if target[1] is None:
            target = target[0], _Manuscript(_proof_body(conn, artifact, budget), lean)
        prior = _Manuscript(_proof_body(conn, old, budget), old["kind"] in KINDS)
        if target[1].shares_work(prior):
            out.add(old["actor_id"])
    return target


def authors(conn, claim_id, version=None, artifact_id=None, *, root=None, other=(), budget=None, lineage=None):
    c=_row(conn, "SELECT claim_id,version,actor_id,parent_claim_id,problem_id FROM claims WHERE claim_id=?",(claim_id,))
    if c is None: raise ProvenanceError("Missing claim provenance")
    version=c["version"] if version is None else version
    if type(version) is not int or not 1 <= version <= c["version"]:
        raise ProvenanceError("Invalid author revision")
    revision=_row(conn, "SELECT actor_id,created_at,content_hash FROM claim_revisions WHERE claim_id=? AND version=?",(claim_id,version))
    if revision is None: raise ProvenanceError("Missing revision provenance")
    out={revision["actor_id"]}
    if version==c["version"]: out.add(c["actor_id"])
    artifact=_row(conn, """SELECT artifact_id,claim_id,claim_version,actor_id,kind,content_hash,created_at,
        length(CAST(content AS BLOB)) AS size FROM artifacts WHERE artifact_id=?""",(artifact_id,)) if artifact_id else None
    if artifact_id and (artifact is None or artifact["claim_id"]!=claim_id or artifact["claim_version"]!=version):
        raise ProvenanceError("Missing exact artifact provenance")
    if artifact: out.add(artifact["actor_id"])
    # For each text, the latest included downstream use subsumes all earlier
    # uses. Keep it even across parents with no matches. Event IDs order the
    # revisions; a fork adds a required prefix, never a ceiling on reuse.
    problem = c["problem_id"]
    seen = set()
    needed = {}
    def remember(keys, stamp):
        for key in keys:
            needed[key] = max(needed.get(key, 0), stamp)
            if key[0] != "S":
                needed[_ANY_FORMAL] = max(needed.get(_ANY_FORMAL, 0), stamp)

    def may_match(keys, stamp):
        for key in keys:
            if stamp < needed.get(key, 0):
                return True
            if key[0] != "S":
                bound = _ANY_FORMAL if key == _UNKNOWN else _UNKNOWN
                if stamp < needed.get(bound, 0):
                    return True
        return False

    for stamp, _, keys in (other if c["parent_claim_id"] else ()):
        remember(keys, stamp)
    required = version
    child_birth = None
    child_fork = None
    through = None
    budget = budget or _Budget()
    target_event = None
    proof_target = None
    while c:
        cid = c["claim_id"]
        if cid in seen or c["problem_id"] != problem:
            raise ProvenanceError("Invalid author ancestry")
        seen.add(cid)
        if len(seen) > MAX_DEPENDENCY_NODES:
            raise ProvenanceLimit("Branch depth exceeded")
        if lineage is not None:
            lineage.append(cid)
        first = through is None and root is not None
        if first:
            timeline, fork = root.timeline, root.fork
        else:
            timeline, fork, _, _ = _lineage(conn, c, budget, version, through)
        if through is None:
            # Each other-side key keeps its OWN last-use date. A later
            # unrelated edit on either side cannot renew that date.
            through = max(timeline[-1][0], other[-1][0] if other else 0)
        if child_birth is not None:
            available = sum(e < child_birth for e, _, _ in timeline)
            if not available:
                raise ProvenanceError("Parent revision missing at branch birth")
            if child_fork:
                base, current = child_fork
                if base > available or current not in (None, available):
                    raise ProvenanceError("Inconsistent fork timeline")
        cutoff = required
        if first and not c["parent_claim_id"]:
            # No ancestor can use either key set. The whole pinned root counts.
            out.update(root.people)
        else:
            for i, (event_id, _, keys) in enumerate(timeline, 1):
                if may_match(keys, event_id):
                    cutoff = max(cutoff, i)
            for event_id, actor, keys in timeline[:cutoff]:
                out.add(actor)
                remember(keys, event_id)
        child_birth = timeline[0][0]
        child_fork = fork
        required = fork[0] if fork and cutoff else 0
        # Retain previous exact content and artifact exclusions independently.
        for row in conn.execute("""SELECT actor_id FROM claim_revisions WHERE claim_id=?
          AND created_at<=? AND (content_hash=? OR (? AND version=1))""",
          (cid,revision["created_at"],revision["content_hash"],cid==claim_id)):
            out.add(row["actor_id"])
        if artifact:
            for row in conn.execute("""SELECT actor_id,artifact_id,created_at FROM artifacts
                WHERE claim_id=? AND kind=? AND content_hash=? AND artifact_id<>? LIMIT ?""",
                (cid,artifact["kind"],artifact["content_hash"],artifact_id,budget.left+1)):
                budget.spend()
                if row["actor_id"] in out:
                    continue
                # Preserve old exclusions. A reversed wall clock must never
                # admit an earlier contributor with an identical artifact.
                if row["created_at"] <= artifact["created_at"]:
                    out.add(row["actor_id"])
                    continue
                if target_event is None:
                    target_event = _artifact_event(conn, artifact_id)
                if _artifact_event(conn, row["artifact_id"]) < target_event:
                    out.add(row["actor_id"])
            proof_target = _proof_writers(conn, cid, problem, artifact, out, budget, proof_target)
        parent_expected=c["parent_claim_id"]
        c=_row(conn, "SELECT claim_id,version,actor_id,parent_claim_id,problem_id FROM claims WHERE claim_id=?",(c["parent_claim_id"],)) if c["parent_claim_id"] else None
        if c is None and parent_expected:
            raise ProvenanceError("Missing parent claim")
    return out


def _submitted(conn, attempt, problem):
    from .v4_order import submission
    try:
        event = submission(conn, attempt)
    except (AttributeError, RecursionError) as exc:
        raise ProvenanceError("Malformed formal submission") from exc
    if event is None or event["problem_id"] != problem:
        raise ProvenanceError("Ambiguous formal submission")
    return event["event_id"]


def _check_commit(conn, artifact, problem, submitted):
    from .v4_order import event
    row = event(conn, "artifact", artifact["artifact_id"], "RESULT_COMMITTED")
    if (not row or row["problem_id"] != problem or row["actor_id"] != artifact["actor_id"]
            or (submitted is not None and row["event_id"] >= submitted)):
        raise ProvenanceError("Ambiguous committed artifact")
    try:
        data = json.loads(row["payload_json"])
    except (TypeError, ValueError, RecursionError) as exc:
        raise ProvenanceError("Malformed artifact event") from exc
    if (not isinstance(data, dict) or type(data.get("claim_version")) is not int
            or any(data.get(k) != artifact[k] for k in ("claim_id", "claim_version", "content_hash", "kind"))):
        raise ProvenanceError("Mismatched committed artifact")
    return row["event_id"]


class _Scan:
    """Successful input facts only, owned by one _archive_status evaluation."""
    def __init__(self, key):
        self.key = key
        self.timelines = {}
        self.pending = None
        self.facts = {}
        self.units = 0
        self.by_key = {}
        self.history = set()
        self.registrations = {}
        self.contributors = {}
        self.source_writers = None


def _related(conn, x, problem, lineage, budget, scan):
    if scan.pending is not None:
        budget.reuse(scan.related_cost)
        return
    # Descend from the source only. Descending from every ancestor would
    # bring in unrelated siblings. Ancestors were validated by authors().
    subjects = set(lineage)
    pending = [lineage[0]]
    before = budget.left
    while pending:
        parent = pending.pop()
        for cid, pid in conn.execute("""SELECT claim_id,problem_id FROM claims
                WHERE parent_claim_id=? LIMIT ?""", (parent,budget.left+1)):
            budget.spend()
            if not cid or pid != problem or cid in subjects:
                raise ProvenanceError("Invalid source descent")
            if len(subjects) >= MAX_DEPENDENCY_NODES:
                raise ProvenanceLimit("Source relations exceeded")
            subjects.add(cid)
            pending.append(cid)
    attempts = {}
    for cid in subjects:
        check_budget()
        for old in conn.execute("""SELECT f.*,a.problem_id,a.target_hash FROM research_archives a
                JOIN formalization_attempts f USING(archive_id)
                WHERE a.claim_id=? LIMIT ?""", (cid,budget.left+2)):
            aid = old["attempt_id"]
            if (old["problem_id"] != problem or old["source_hash"] != old["target_hash"]
                    or not aid or aid in attempts):
                raise ProvenanceError("Ambiguous archive provenance")
            if aid != x["attempt_id"]:
                budget.spend()
            attempts[aid] = old
    if x["attempt_id"] not in attempts:
        raise ProvenanceError("Missing current archive")
    scan.related_cost = before-budget.left
    scan.pending = attempts


def _possible(formal):
    # None means unknown, never evidence of a mismatch. Only a proven
    # time bound can make an unknown registration immaterial.
    try:
        return tuple(_declarations(formal))
    except _DraftError:
        return None


class _Past(NamedTuple):
    units: int
    keys: tuple | None
    version: int
    stamp: int | None
    committed: int
    claim: object
    attempt: object


def _past_declaration(conn, old, problem, budget, svc):
    # Only a genuinely absent event may be isolated. A duplicate or malformed
    # submission cannot be ignored, even if the current text looks different.
    try:
        stamp = _submitted(conn, old, problem)
    except ProvenanceError:
        if svc is None or conn.execute("""SELECT 1 FROM events WHERE entity_type='finalization'
                AND entity_id=? AND event_type='FORMALIZATION_SUBMITTED' LIMIT 1""",
                (old["attempt_id"],)).fetchone():
            raise
        stamp = None
    a = _row(conn, """SELECT a.artifact_id,a.claim_id,a.claim_version,a.actor_id,
                a.kind,a.content_hash,r.formal_statement,r.actor_id AS revision_author
            FROM artifacts a JOIN claim_revisions r ON r.claim_id=a.claim_id AND r.version=a.claim_version
            WHERE a.artifact_id=? AND a.claim_id=? AND a.problem_id=?""",
            (old["formal_artifact_id"],old["formal_claim_id"],problem))
    if (not a or a["kind"] != "lean_proof" or not isinstance(a["formal_statement"], str)
            or not a["formal_statement"].strip() or not a["revision_author"]
            or type(a["claim_version"]) is not int or a["claim_version"] < 1
            or old["actor_id"] not in (a["actor_id"],a["revision_author"])):
        raise ProvenanceError("Missing historical formal target")
    committed = _check_commit(conn, a, problem, stamp)
    units = len(a["formal_statement"].encode()) // 4096
    budget.spend(units)
    if stamp is None:
        from . import research_cycle
        from .models import ConflictError, NotFoundError
        try:
            target, digest = research_cycle._target(svc,conn,a["claim_id"],a["artifact_id"],budget=budget.work)
        except WorkLimit:
            raise
        except (ConflictError,NotFoundError,ValueError) as exc:
            raise ProvenanceError("Unconfirmed sibling submission") from exc
        if (digest != old["formal_hash"] or target["claim"]["formal_statement"] != a["formal_statement"]
                or target["author_actor_id"] != a["revision_author"]):
            raise ProvenanceError("Unconfirmed sibling target")
    c = _row(conn, "SELECT claim_id,version,parent_claim_id,problem_id FROM claims WHERE claim_id=?",
             (old["formal_claim_id"],))
    if (not c or c["problem_id"] != problem or type(c["version"]) is not int
            or c["version"] < a["claim_version"]):
        raise ProvenanceError("Invalid registered claim")
    return _Past(units, _possible(a["formal_statement"]), a["claim_version"], stamp, committed, c, old)


def _candidates(conn, current, problem, declarations, budget, scan, svc):
    # Index only a still-single version with no parent. For a revised
    # claim, a fork, or an unknown signature, inspect history even on a miss.
    # Validate the other attempts before filtering; never cache an exception.
    own = scan.facts.get(current)
    budget.reuse(scan.units - (own.units if own else 0))
    for aid in tuple(scan.pending):
        if aid == current:
            continue
        budget.work.add_candidate()
        fact = _past_declaration(conn,scan.pending[aid],problem,budget,svc)
        if fact.claim["version"] > 1 or fact.claim["parent_claim_id"] or not fact.keys:
            scan.history.add(aid)
        else:
            for key in fact.keys:
                scan.by_key.setdefault(key,set()).add(aid)
        scan.facts[aid] = fact
        scan.units += fact.units
        del scan.pending[aid]
    ids = scan.history.union(*(scan.by_key.get(key,()) for key in declarations))
    ids.discard(current)
    budget.work.add_candidate(len(ids))
    for aid in sorted(ids):
        check_budget()
        yield scan.facts[aid]


def _born_later(conn, claim, first_use, upper, budget):
    budget.spend()
    # Require an unambiguous creation, not merely a surviving later edit.
    cid = claim["claim_id"]
    rows = _rows(conn, """SELECT e.event_id,e.event_type,e.problem_id,e.payload_json,e.actor_id,r.actor_id AS author
        FROM events e LEFT JOIN claim_revisions r ON r.claim_id=e.entity_id AND r.version=1
        WHERE e.entity_type='claim' AND e.entity_id=? AND e.event_type IN
        ('CLAIM_PROPOSED','CONFLICT_BRANCHED') ORDER BY e.event_id LIMIT 2""",(cid,))
    if (len(rows) != 1 or rows[0]["event_type"] != "CLAIM_PROPOSED"
            or not rows[0]["author"] or rows[0]["author"] != rows[0]["actor_id"]
            or rows[0]["problem_id"] != claim["problem_id"] or rows[0]["event_id"] >= upper):
        raise ProvenanceError("Ambiguous registration birth")
    try:
        data = json.loads(rows[0]["payload_json"])
    except (TypeError, ValueError, RecursionError) as exc:
        raise ProvenanceError("Invalid registration birth") from exc
    if not isinstance(data,dict) or type(data.get("version")) is not int or data["version"] != 1:
        raise ProvenanceError("Missing initial registration")
    birth = rows[0]["event_id"]
    if birth <= first_use:
        return False
    if _row(conn, """SELECT 1 FROM events WHERE entity_type='claim' AND entity_id=?
        AND event_type='CLAIM_UPDATED' AND event_id<=? LIMIT 1""",(cid,birth)):
        raise ProvenanceError("Edit before registration")
    return True


def _registrations(conn, fact, problem, first_use, budget, scan):
    # The submission pins one revision. Earlier contributions can also
    # occur in revisions registered after that submission, on any node.
    c = fact.claim
    birth = fork = None
    seen = set()
    while c:
        cid = c["claim_id"]
        if not cid or cid in seen or c["problem_id"] != problem:
            raise ProvenanceError("Invalid registration path")
        seen.add(cid)
        if len(seen) > MAX_DEPENDENCY_NODES:
            raise ProvenanceLimit("Registration depth exceeded")
        root = birth is None
        version = c["version"]
        # For a plain terminal ancestor, a verified creation strictly
        # between first use and the child's birth rules out all earlier
        # contributions. A conflict base or another parent still needs
        # the complete path. This shortcut never removes a prior vote gate.
        if (not root and not fork and not c["parent_claim_id"]
                and type(version) is int and version > 1
                and _born_later(conn,c,first_use,birth,budget)):
            break
        key = cid, version
        if key in scan.registrations:
            cost, rows, next_fork = scan.registrations[key]
            budget.reuse(cost)
            budget.work.add_candidate(len(rows)-int(root))
        else:
            before = budget.left
            rows,next_fork,_ = _timeline(conn,c,budget,version,None,formal_only=True)
            scan.registrations[key] = before-budget.left, rows, next_fork
        if root:
            if len(rows) != version or not 1 <= fact.version <= version:
                raise ProvenanceError("Missing submitted revision")
            event, _, keys = rows[fact.version-1]
            if event >= fact.committed or keys != fact.keys:
                raise ProvenanceError("Inconsistent registration")
        else:
            available = sum(event < birth for event,_,_ in rows)
            if not available or (fork and (fork[0] > available or fork[1] not in (None,available))):
                raise ProvenanceError("Inconsistent registration ancestry")
        yield cid, rows
        birth, fork = rows[0][0], next_fork
        parent = c["parent_claim_id"]
        if not parent:
            break
        c = _row(conn,"SELECT claim_id,version,parent_claim_id,problem_id FROM claims WHERE claim_id=?",(parent,))
        if c is None:
            raise ProvenanceError("Missing registration parent")


def _earlier_authors(conn, x, problem, submitted, right, lineage, work, scan, svc):
    budget = _Budget(work)
    declarations = {k for k in right.timeline[-1][2] if k[0] != "S"}
    if not declarations or _UNKNOWN in declarations:
        raise ProvenanceError("Missing or ambiguous target declaration")
    first_use = right.first_use
    found = set()

    def include(cid, cutoff, old=None):
        # Only an actual prior matching submission contributes its artifact
        # and submitter. Registration alone contributes a revision prefix.
        key = cid, cutoff, old["attempt_id"] if old else None
        if key not in scan.contributors:
            before = budget.left
            people = authors(conn,cid,cutoff,old["formal_artifact_id"] if old else None,budget=budget)
            if old:
                people.add(old["actor_id"])
            scan.contributors[key] = before-budget.left, people
        else:
            cost, people = scan.contributors[key]
            budget.reuse(cost)
            work.add_candidate(max(0,len(people)-1))
        found.update(people)

    _related(conn,x,problem,lineage,budget,scan)
    for fact in _candidates(conn,x["attempt_id"],problem,declarations,budget,scan,svc):
        matching = fact.keys is None or not declarations.isdisjoint(fact.keys)
        if matching and fact.stamp is None:
            raise ProvenanceError("Missing related submission")
        prior = matching and fact.stamp < submitted
        if prior:
            # A prior ambiguous submission may match. Include the entire
            # submitted prefix, artifact, submitter and applicable ancestors.
            include(fact.claim["claim_id"],fact.version,fact.attempt)
            if not fact.claim["parent_claim_id"] and fact.version == fact.claim["version"]:
                continue
        if not matching and fact.stamp is not None and not fact.claim["parent_claim_id"]:
            # A later independent root, entirely born after first use, cannot
            # supply an earlier revision. Never infer this from wall time.
            if _born_later(conn,fact.claim,first_use,fact.committed,budget):
                continue
        for cid, rows in _registrations(conn,fact,problem,first_use,budget,scan):
            covered = fact.version if prior and cid == fact.claim["claim_id"] else 0
            cutoff = 0
            for i,(event,_,keys) in enumerate(rows,1):
                if event >= first_use:
                    break
                if i > covered and (keys is None or not declarations.isdisjoint(keys)):
                    cutoff = i
            if cutoff:
                if fact.stamp is None:
                    raise ProvenanceError("Missing related submission")
                include(cid,cutoff)
    return found


class _Root(NamedTuple):
    timeline: list
    fork: tuple | None
    budget: _Budget
    people: frozenset
    first_use: int


def _review_root(conn, target, problem, submitted, work, memo=None, *, formal=False):
    c, a = target["claim"], target["artifact"]
    budget = _Budget(work)
    budget.timelines = memo
    current = _row(conn, """SELECT claim_id,version,parent_claim_id,problem_id
        FROM claims WHERE claim_id=?""", (c["claim_id"],))
    if not current or current["version"] != c["version"] or current["problem_id"] != problem:
        raise ProvenanceError("Mismatched review target")
    timeline, fork, people, matches = _lineage(conn, current, budget, c["version"], None, pinned=c)
    if c["version"] not in matches:
        raise ProvenanceError("Missing exact declaration history")
    stamp, actor, _ = timeline[-1]
    committed = _check_commit(conn, a, problem, submitted)
    if stamp >= committed or actor != target["author_actor_id"]:
        raise ProvenanceError("Inconsistent review history")
    # Do not infer independence from a partial list of authors on a fork.
    direct = people if not current["parent_claim_id"] else None
    first = _first_use(conn, target, problem, committed, timeline, matches, budget, direct) if formal else stamp
    return _Root(timeline, fork, budget, people, first)


def review_authors(conn, x, source, formal, work, svc=None):
    """One exclusion set for eligibility, both vote paths and recounts."""
    problem = source["problem"]["problem_id"]
    submitted = _submitted(conn, x, problem)
    key = conn, conn.total_changes, problem, x["archive_id"], x["source_hash"]
    batch = work.author_batch and conn.in_transaction
    scan = work.author_history if batch else None
    if scan is None or scan.key != key:
        scan = _Scan(key)
        if batch:
            work.author_history = scan
    lineage = []
    left = _review_root(conn, source, problem, submitted, work, scan.timelines if batch else None)
    right = _review_root(conn, formal, problem, submitted, work, formal=True)
    result = {x["actor_id"]}
    for target, root, peer in ((source,left,right), (formal,right,left)):
        c, a = target["claim"], target["artifact"]
        # Without a parent, authors() never matches keys against the other
        # side. Reuse only that fixed source's writer facts, after the per-
        # submission checks above. Charge both limits exactly as on a miss.
        identity = c["claim_id"], c["version"], a["artifact_id"]
        if root is left and scan.source_writers and scan.source_writers[0] == identity:
            _, writers, cost = scan.source_writers
            root.budget.spend(cost)
            lineage.append(c["claim_id"])
        else:
            before = root.budget.left
            writers = authors(conn, *identity, root=root, other=peer.timeline,
                              budget=root.budget, lineage=lineage if root is left else None)
            if batch and root is left and len(lineage) == 1:
                scan.source_writers = identity, frozenset(writers), before-root.budget.left
        result.update(writers)
    result.update(_earlier_authors(conn,x,problem,submitted,right,lineage,work,scan,svc))
    return result
