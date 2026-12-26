"""Operator-side scheduling and catalogue pressure regressions. Synthetic only."""
import sqlite3
import pytest
from datetime import datetime, timedelta, timezone
from contextlib import contextmanager
from math_hub import another, research_cycle
from math_hub.draft_ledger import DispatchLog, InlineHints
from test_v38_scheduling import hub, as_
from test_dual_compute import Fake, Pool, draft
from dual_compute import Advice, windows_slots
from dual_intake import _formal_reserve


def test_backfill_does_not_displace_formal_work():
    c = sqlite3.connect(":memory:")
    c.executescript("""CREATE TABLE verification_jobs(job_id TEXT, status TEXT);
                       CREATE TABLE verification_retry_state(job_id TEXT, ready_at TEXT);
                       CREATE TABLE lean_prechecks(state TEXT,precheck_id TEXT);
                       CREATE TABLE lean_precheck_retry_state(precheck_id TEXT, ready_at REAL);""")
    assert _formal_reserve(c, cold=True) == 0
    c.execute("INSERT INTO verification_jobs VALUES ('one','QUEUED')")
    assert not windows_slots(18432, .7, _formal_reserve(c))
    imminent = datetime.now(timezone.utc) + timedelta(seconds=81)
    c.execute("INSERT INTO verification_retry_state VALUES ('one',?)", (imminent.isoformat(),))
    assert not windows_slots(18432, .7, _formal_reserve(c))
    c.execute("DELETE FROM verification_retry_state")
    later = datetime.now(timezone.utc) + timedelta(minutes=2)
    c.execute("INSERT INTO verification_retry_state VALUES ('one',?)", (later.isoformat(),))
    assert windows_slots(18432, .7, _formal_reserve(c)) == 1
    assert not windows_slots(8192, .7, _formal_reserve(c))
    assert not windows_slots(18432, .7, _formal_reserve(c, cold=True))
    c.execute("INSERT INTO lean_prechecks(state) VALUES ('RUNNING')")
    assert not windows_slots(18432, .7, _formal_reserve(c))
    c.execute("DELETE FROM lean_prechecks")
    c.execute("UPDATE verification_jobs SET status='RUNNING'")
    assert not windows_slots(18432, .7, _formal_reserve(c))
    c.execute("UPDATE verification_jobs SET status='QUEUED'")
    c.execute("UPDATE verification_retry_state SET ready_at=?", (datetime.now(timezone.utc).isoformat(),))
    assert not windows_slots(18432, .7, _formal_reserve(c))
    c.close()


def test_other_precheck_has_priority_with_real_retry_clocks(hub):
    import time
    from math_hub import exclusive_resources
    from test_node_precheck import request
    uid, _ = request(hub, opt=False)

    def check(idle, slots):
        assert exclusive_resources.has_pending_stages(hub.db) == (not idle)
        with hub.db.read_tx() as c:
            assert windows_slots(18432, .7, _formal_reserve(c)) == slots
            assert not windows_slots(18432, .7, _formal_reserve(c, cold=True))

    check(False, 0)  # No retry row.
    with hub.db.write_tx() as c:
        c.execute("INSERT INTO lean_precheck_retry_state VALUES (?,4096,1,?,'ADMISSION_WAIT')",
                  (uid, time.time()+180))
    check(True, 1)  # Warm guest only, after reserving a full formal tier.
    with hub.db.write_tx() as c:
        c.execute("UPDATE lean_precheck_retry_state SET ready_at=?", (time.time()+45,))
    check(True, 0)  # Retry inside a single local wave.
    with hub.db.write_tx() as c:
        c.execute("UPDATE lean_precheck_retry_state SET ready_at=?", (time.time()-1,))
    check(False, 0)
    with hub.db.write_tx() as c:
        c.execute("UPDATE lean_precheck_retry_state SET ready_at=?", (time.time()+180,))
        c.execute("UPDATE lean_prechecks SET state='RUNNING'")
    check(False, 0)


@pytest.mark.parametrize("lost_reply", [False, True])
def test_real_ledger_unsent_sibling_keeps_original_deadline(hub, tmp_path, monkeypatch, lost_reply):
    import io
    import json
    from types import SimpleNamespace
    from test_dual_compute import BODY
    from math_hub import draft_ledger
    import dual_compute as dc
    import dual_intake as op

    clock = [0.]
    for module in (dc, op, draft_ledger):
        monkeypatch.setattr(module, "time", SimpleNamespace(monotonic=lambda:clock[0], sleep=lambda _:None))
    ledger = DispatchLog(tmp_path)
    mail = InlineHints(ledger, ["owner"])
    mail.reset()
    mail.switch.write_text("{}")
    drafts = {"a":draft(), "b":draft(BODY+" ")}
    for aid, d in drafts.items():
        mail.observe("owner","commit_result",dict(kind="lean_proof",content=d.source),
                     dict(actor_id="owner",artifact_id=aid,content_hash=d.digest))
        clock[0] += 2
    clock[0] = 89.
    win = dc.Windows.__new__(dc.Windows)
    win.proc = SimpleNamespace(stdin=io.BytesIO(), kill=lambda:None)
    def capacity(group, *, may_restart=True):
        if not may_restart:
            clock[0] = 91.  # Expire a between reservation and first byte.
        return len(group)
    win.capacity = capacity
    def read(timeout):
        if lost_reply:
            raise BrokenPipeError()
        return [dict(digest=drafts["b"].digest,state="compiled")]
    win.read = read
    worker = op.Intake(hub.db, ["owner"], Pool([win]), ledger)
    worker.mail = mail
    worker.warm = lambda:None
    def load(key):
        worker.loaded[key] = ()
        return drafts[key[1]]
    worker.load = load
    worker.process_grants()
    assert not win.proc.stdin.getvalue()
    assert not ledger.seen(("owner","a")) and not ledger.seen(("owner","b"))
    with ledger.open() as c:
        assert c.execute("SELECT aid,state,expires FROM hints ORDER BY aid").fetchall() == [
            ("a","taken",90.), ("b","pending",92.)]
    worker.process_grants()
    worker.process_grants()
    assert json.loads(win.proc.stdin.getvalue())[1] == [drafts["b"].source]
    assert ledger.seen(("owner","b")) and ledger.snapshot()("owner","b") is lost_reply
    assert not ledger.seen(("owner","a"))


def test_mac_wait_reason_does_not_follow_the_next_draft(monkeypatch):
    from test_dual_compute import BODY, BOOT, Mac, peer
    mac = Mac(None, [], boot=BOOT)
    first, second = draft(), draft(BODY + " ")
    calls = []
    monkeypatch.setattr(mac, "permitted", lambda d: d is first or len(calls) < 3)

    def probe(sender, hashes, **kwargs):
        calls.append(hashes)
        return dict(sample=dict(throttle=0, temp=60, memory=1), slots=1)

    monkeypatch.setattr(peer, "probe", probe)
    assert mac.capacity([first]) == 0 and mac.blocked == "peer_memory"
    assert mac.capacity([second]) == 0
    assert calls == [[], [first.digest], []]
    assert mac.blocked == "grant_expired"


def test_reasons_are_aggregate_only(tmp_path):
    ledger = DispatchLog(tmp_path)
    mail = InlineHints(ledger, [])
    mail.reset()
    h = Fake("mac")
    pool = Pool([h], guard=lambda:False)
    r = pool.run([draft()])
    assert r[0].reason == "guard"
    pool.disabled.add(h)
    r += pool.run([draft()])
    assert r[-1].reason == "disabled" and not h.work
    mail.count(r + [Advice("mac", "compiled")])
    with ledger.open() as db:
        assert dict(db.execute("SELECT * FROM delay_reasons")) == {"guard":1, "disabled":1}
        assert db.execute("SELECT sum(n) FROM totals").fetchone()[0] == 3
        assert not db.execute("SELECT * FROM deliveries").fetchall()


def test_paging_equivalence_and_io_plans(hub, monkeypatch):
    ids = []
    for i, problem in enumerate(("Topology", "Graphs")):
        pid = hub.register_problem(title=problem, original_statement=problem, source_ref="test",
                                   idempotency_key=f"p{i}", **as_(0))["problem_id"]
        ids.append(pid)
        hub.commit_result(problem_id=pid, title=problem, content="ordinary", kind="proof", **as_(0))
    claim = hub.propose_claim(problem_id=ids[0], title="Attached", statement="True", **as_(0))["claim_id"]
    tied = hub.commit_result(problem_id=ids[0], claim_id=claim,expected_claim_version=1,
                             title="Attached", content="proof",kind="proof", **as_(0))
    for lookup in (claim,tied["artifact_id"]):
        hits = another.search_research_knowledge(hub, query=lookup, problem_id=ids[0], titles_only=True)
        assert [a["id"] for a in hits["results"]] == [tied["artifact_id"]]
        assert not another.search_research_knowledge(hub, query=lookup, problem_id=ids[1], titles_only=True)["results"]
    with hub.db.write_tx() as conn:
        row = dict(conn.execute("SELECT * FROM artifacts LIMIT 1").fetchone())
        for i in range(120):
            row.update(artifact_id=f"test_{i:03}", problem_id=ids[i%2], title="Needle" if i%3 else "row",
                       content="X"*16000, created_at="2026-01-01")
            conn.execute("INSERT INTO artifacts VALUES (" + ",".join("?" for _ in row) + ")",tuple(row.values()))
    plans = []
    original = hub.db.read_tx

    @contextmanager
    def traced():
        with original() as c:
            statements = []
            c.set_trace_callback(statements.append)
            yield c
            c.set_trace_callback(None)
            for stmt in statements:
                if "FROM artifacts" in stmt or "FROM lane_queue q" in stmt:
                    plans.extend(r[3] for r in c.execute("EXPLAIN QUERY PLAN "+stmt))
    monkeypatch.setattr(hub.db,"read_tx",traced)
    for pid in (*ids, None):
        for start in (0, 7, 36, 90):
            with original() as c:
                expected = [r[0] for r in c.execute(
                    """SELECT artifact_id FROM artifacts WHERE (? IS NULL OR problem_id=?)
                       AND instr(lower(title),'needle') ORDER BY created_at DESC,artifact_id LIMIT 8 OFFSET ?""",
                    (pid,pid,start))]
                ordered = [r[0] for r in c.execute("""SELECT artifact_id FROM artifacts WHERE problem_id=?
                           ORDER BY created_at,artifact_id LIMIT 7 OFFSET ?""",(pid,start))]
            got = another.search_research_knowledge(hub, query="needle", problem_id=pid,
                                                   titles_only=True, offset=start, limit=7)
            assert [r["id"] for r in got["results"]] == expected[:7]
            assert got["next_offset"] == (start+7 if len(expected)>7 else None)
            if pid:
                assert [r["artifact_id"] for r in hub.list_artifacts(pid,7,start)] == ordered
        assert research_cycle.list_lane_queue(hub, pid, limit=2) == []
    assert any("COVERING INDEX idx_artifact_catalog" in p for p in plans)
    assert any("idx_lane_page" in p for p in plans)
    assert any("idx_lane_problem_page" in p for p in plans)
    assert any("COVERING INDEX idx_artifact_titles" in p for p in plans)


def test_reopen_prior_schema_preserves_readability(hub):
    from math_hub.db import HubDatabase
    pid = hub.register_problem(title="Old", original_statement="old", source_ref="test",
                               idempotency_key="old", **as_(0))["problem_id"]
    rec = hub.commit_result(problem_id=pid, title="Existing", content="x", kind="proof", **as_(0))
    indexes = ("idx_artifact_catalog","idx_artifact_titles","idx_lane_page","idx_lane_problem_page","idx_archive_claim_artifact")
    with hub.db.write_tx() as c:
        for name in indexes:
            c.execute("DROP INDEX " + name)
    def query():
        return another.search_research_knowledge(hub, query="Existing", titles_only=True)["results"]
    before = query()
    assert [a["id"] for a in before] == [rec["artifact_id"]]
    with HubDatabase(hub.db.db_path).read_tx() as c:
        assert set(indexes) <= {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='index'")}
    assert before == query()


def test_skewed_lane_pages_keep_tie_order():
    c = sqlite3.connect(":memory:")
    from math_hub.db_schema import SCHEMA_SQL
    c.executescript(SCHEMA_SQL)
    c.execute("PRAGMA foreign_keys=OFF")
    c.executemany("INSERT INTO lane_queue VALUES (?,?,'c','a','actor','proof',?)",
                  [(str(i),"rare" if i%97 == 0 else "popular",str(i//100)) for i in range(900)])
    # A scoped page must compose with the NOT EXISTS filter.
    assert list(research_cycle._queue_entries(None,c,include_archived=False,
                                              page=("missing",6,2))) == []
    for scope, args in [("",()),(" WHERE problem_id=?",("rare",)),(" WHERE problem_id=?",("popular",))]:
        stmt = scope+" ORDER BY created_at,target_hash LIMIT 6 OFFSET 2"
        assert list(c.execute("SELECT * FROM lane_queue"+stmt,args)) == list(
            c.execute("SELECT * FROM lane_queue NOT INDEXED"+stmt,args))
    c.close()


def test_expired_confirmation_does_not_send(monkeypatch):
    from io import BytesIO
    from types import SimpleNamespace
    import dual_compute as dc
    w = dc.Windows.__new__(dc.Windows)
    w.proc = SimpleNamespace(stdin=BytesIO(), kill=lambda:None)
    w.capacity = lambda *a, **kw: 1
    w.reserve_mb = lambda: 0
    monkeypatch.setattr(dc.memory, "windows_available_mb", lambda: 16000)
    clock = iter([0., 10.01])
    monkeypatch.setattr(dc,"time",SimpleNamespace(monotonic=lambda:next(clock),sleep=lambda _:None))
    r = w.run([draft()])
    assert r[0].state == "not_sent" and not w.proc.stdin.getvalue()


def test_warm_windows_backfills_exact_smaller_draft(monkeypatch):
    import itertools
    from types import SimpleNamespace
    import dual_compute as dc
    from test_dual_compute import BODY
    small, large = draft(), draft("import Mathlib\n" + BODY)
    assert (small.tier,large.tier) == (4096,8192)
    w = dc.Windows.__new__(dc.Windows)
    w.opened = dc.time.monotonic()
    w.proc = SimpleNamespace(poll=lambda:None)
    w.last = (0,0)
    w.reserve_mb = lambda:0
    clock = itertools.count(1)
    def sample():
        n = next(clock)
        return n, 2*n
    monkeypatch.setattr(dc, "cpu_sample", sample)
    monkeypatch.setattr(dc.memory, "windows_available_mb", lambda:9000)
    claimed, sent = [], []
    def run(group, *, confirm):
        assert confirm()
        sent.extend(group)
        return [Advice("windows","compiled")]
    w.run = run
    pool = Pool([w], claim=lambda group:claimed.extend(group) is None)
    replies = pool.run([large,small], seconds=.8)
    assert sent == claimed == [small]
    assert [r.state for r in replies] == ["deferred","compiled"]


def test_expiry_inside_confirmation_keeps_the_same_guest(monkeypatch):
    from io import BytesIO
    from types import SimpleNamespace
    import threading
    import dual_compute as dc
    from test_dual_compute import BODY

    elapsed, killed = threading.Event(), threading.Event()
    class Observed(dc._SendDeadline):
        def run(self):
            super().run()
            elapsed.set()
    monkeypatch.setattr(dc, "_SendDeadline", Observed)
    w = dc.Windows.__new__(dc.Windows)
    guest = SimpleNamespace(stdin=BytesIO(), kill=killed.set)
    w.proc = guest
    w.capacity = lambda ds, **kw: 1
    first, second = draft(), draft(BODY+" ")
    def confirm():
        if elapsed.wait(2):
            dc.time.sleep(.05)
            return True
    result, = w.run([first], confirm=confirm, permit_until=lambda _:dc.time.monotonic()+.1)
    assert elapsed.is_set() and result.state == "not_sent"
    assert not guest.stdin.getvalue() and not killed.is_set()
    w.read = lambda timeout:[dict(digest=second.digest,state="compiled")]
    result, = w.run([second])
    assert result.state == "compiled" and w.proc is guest and not killed.is_set()
    assert guest.stdin.getvalue().count(b"\n") == 1


@pytest.mark.parametrize("priority", ["formal", "precheck"])
def test_mixed_tiers_yield_without_starving_mac_or_losing_windows(monkeypatch, priority):
    from types import SimpleNamespace
    import itertools
    import dual_compute as dc
    from test_dual_compute import BODY
    from math_hub.db_schema import SCHEMA_SQL

    c = sqlite3.connect(":memory:", check_same_thread=False)
    c.executescript(SCHEMA_SQL)
    c.execute("PRAGMA foreign_keys=OFF")
    if priority == "formal":
        c.execute("INSERT INTO verification_jobs VALUES "
                  "('j','p','c',1,'a','h','t','[]','RUNNING','owner','s','now',NULL,NULL)")
    else:
        c.execute("INSERT INTO lean_prechecks VALUES "
                  "('q','owner','a','h','t','s','QUEUED',1,NULL,NULL,NULL)")
    w = dc.Windows.__new__(dc.Windows)
    clock, samples, checks = [0.], itertools.count(1), []
    monkeypatch.setattr(dc, "time", SimpleNamespace(monotonic=lambda:clock[0],
                        sleep=lambda s:clock.__setitem__(0,round(clock[0]+s,5))))
    monkeypatch.setattr(dc, "cpu_sample", lambda: (next(samples),next(samples)*2))
    monkeypatch.setattr(dc.memory, "windows_available_mb", lambda:24576)
    w.opened, w.last, w.proc = 0., (0,0), SimpleNamespace(poll=lambda:None)
    def reserve():
        checks.append(_formal_reserve(c))
        return checks[-1]
    w.reserve_mb = reserve
    small, large = draft(), draft("import Mathlib\n" + BODY)
    for group in ([large], [large, small]):
        checks.clear()
        results = Pool([w]).run(group, seconds=20)
        assert all(r.state == "deferred" for r in results)
        assert 1 <= len(checks) <= 10
    # Mac becomes available between Windows polls and must proceed independently.
    checks.clear()
    mac, probes = dc.Mac(None, [small.digest, large.digest]), []
    def capacity(ds):
        probes.append(clock[0])
        return int(len(probes) > 1)
    mac.capacity = capacity
    mac.run = lambda ds:[Advice("mac", "compiled")]
    results = Pool([w,mac]).run([large,small], seconds=20)
    assert all(r.host == "mac" and r.state == "compiled" for r in results)
    assert probes[1] - probes[0] < 1 and len(checks) == 1

    # A priority task finishing during this batch must not discard a live grant.
    checks.clear()
    def release():
        current = reserve()
        c.execute("DELETE FROM verification_jobs")
        c.execute("DELETE FROM lean_prechecks")
        return current
    w.reserve_mb = release
    from io import BytesIO
    w.proc.stdin, w.proc.kill = BytesIO(), lambda:None
    w.read = lambda timeout:[dict(digest=small.digest,state="compiled")]
    local = Pool([w])
    for expected in (3, 2):  # blocked, reopened, final check; next batch has no wait.
        checks.clear()
        expires = clock[0]+3
        result, = local.run([small], seconds=20, windows_permit=lambda d:expires)
        assert result.state == "compiled" and len(checks) == expected
    c.close()


def test_windows_rechecks_after_confirmation(monkeypatch):
    from io import BytesIO
    from types import SimpleNamespace
    import dual_compute as dc
    w = dc.Windows.__new__(dc.Windows)
    w.proc = SimpleNamespace(stdin=BytesIO(), kill=lambda:None)
    w.reserve_mb = lambda:0
    monkeypatch.setattr(dc.memory,"windows_available_mb",lambda:18432)
    w.capacity = lambda ds, **kw: w._slots(ds,1)
    def changed():
        w.reserve_mb = lambda: 2**30
        return True
    result = w.run([draft()], confirm=changed)
    assert result[0].state == "not_sent" and not w.proc.stdin.getvalue()


@pytest.mark.parametrize("during_start", ["formal", "precheck", "memory", "unchanged"])
def test_windows_last_check_follows_watchdog_start(monkeypatch, during_start):
    from io import BytesIO
    from types import SimpleNamespace
    from math_hub.db_schema import SCHEMA_SQL
    import dual_compute as dc
    c = sqlite3.connect(":memory:")
    c.executescript(SCHEMA_SQL)
    c.execute("PRAGMA foreign_keys=OFF")
    assert _formal_reserve(c) == 0
    free = [18432]
    class Interleave(dc._SendDeadline):
        def start(self):
            super().start()
            if during_start == "formal":
                c.execute("INSERT INTO verification_jobs VALUES "
                          "('j','p','c',1,'a','h','t','[]','RUNNING','owner','s','now',NULL,NULL)")
            elif during_start == "precheck":
                c.execute("INSERT INTO lean_prechecks VALUES "
                          "('q','owner','a','h','t','s','QUEUED',1,NULL,NULL,NULL)")
            elif during_start == "memory":
                free[0] = 1024
    monkeypatch.setattr(dc, "_SendDeadline", Interleave)
    monkeypatch.setattr(dc, "cpu_sample", lambda:(1,2))
    monkeypatch.setattr(dc.memory, "windows_available_mb", lambda:free[0])
    checked = []
    def reserve():
        checked.append(_formal_reserve(c))
        return checked[-1]
    d = draft()
    w = dc.Windows.__new__(dc.Windows)
    w.opened, w.last = dc.time.monotonic(), (0,0)
    w.proc = SimpleNamespace(stdin=BytesIO(), kill=lambda:None, poll=lambda:None)
    w.read = lambda timeout:[dict(digest=d.digest,state="compiled")]
    w.reserve_mb = reserve
    result, = w.run([d])
    c.close()
    assert len(checked) == 1  # Move the final check; do not add another scan.
    if during_start == "unchanged":
        assert result.state == "compiled" and w.proc.stdin.getvalue().count(b"\n") == 1
    else:
        assert w.proc.stdin.getvalue() == b"" and result.state == "not_sent"


def test_inline_windows_rechecks_each_grant_after_reservation(monkeypatch):
    from io import BytesIO
    from types import SimpleNamespace
    from math_hub import draft_ledger
    from test_dual_compute import BODY
    import dual_compute as dc
    import dual_intake as intake
    clock = [1.]
    test_clock = SimpleNamespace(monotonic=lambda: clock[0], sleep=lambda _:None)
    for mod in (dc, intake, draft_ledger):
        monkeypatch.setattr(mod, "time", test_clock)
    w = dc.Windows.__new__(dc.Windows)
    w.proc = SimpleNamespace(stdin=BytesIO(), kill=lambda:None)
    w.capacity = lambda ds, **kw: w._slots(ds,1)
    monkeypatch.setattr(dc.memory, "windows_available_mb", lambda: 24576)
    monkeypatch.setattr(dc.os, "cpu_count", lambda: 8)
    def reserve():
        clock[0] = 3.   # Only the second grant expires during final priority check.
        return 0
    w.reserve_mb = reserve
    seen = []
    worker = intake.Intake(None, ["owner"], Pool([w]))
    worker.mail = SimpleNamespace(count=seen.extend, publish=lambda *args: None)
    worker.warm = lambda: None
    worker.clear_for_advice = lambda: True
    ds = {("owner","first"):draft(), ("owner","second"):draft(BODY+" ")}
    worker.load = ds.get
    worker.pending = {k:(dc.time.monotonic(),draft_ledger.Grant(*k,d.digest,10 if k[1]=="first" else 2))
                      for k,d in ds.items()}
    worker.run_once()
    assert not w.proc.stdin.getvalue()
    assert [r.state for r in seen] == ["not_sent","not_sent"]
    # A delayed watchdog startup expires the FIRST grant only, then the send budget.
    target = [5.]
    def delayed(*args):
        return SimpleNamespace(start=lambda: clock.__setitem__(0,target[0]), cancel=lambda:None, join=lambda:None)
    monkeypatch.setattr(dc, "_SendDeadline", delayed)
    w.reserve_mb = lambda:0
    w.read = lambda timeout: [dict(digest=d.digest, state="compiled") for d in ds.values()]
    for first_expires, jump in [(4.,5.), (50.,16.)]:
        target[0] = jump
        seen.clear()
        worker.pending = {k:(dc.time.monotonic(),draft_ledger.Grant(*k,d.digest,
                          first_expires if k[1]=="first" else 50.)) for k,d in ds.items()}
        worker.run_once()
        assert not w.proc.stdin.getvalue()
        assert [r.state for r in seen] == ["not_sent","not_sent"]
    # Same synthetic pair, both still covered. A blanket rejection would fail here.
    seen.clear()
    worker.pending = {k:(dc.time.monotonic(),draft_ledger.Grant(*k,d.digest,50))
                      for k,d in ds.items()}
    worker.run_once()
    assert w.proc.stdin.getvalue().count(b"\n") == 1
    assert [r.state for r in seen] == ["compiled","compiled"]


def test_watchdog_startup_is_charged_and_late_send_never_replayed(monkeypatch):
    import threading
    from types import SimpleNamespace
    import dual_compute as dc
    clock = [0.]
    killed = threading.Event()
    attempts = []
    class SlowStart(dc._SendDeadline):
        def start(self):
            clock[0] += 9.
            super().start()
    monkeypatch.setattr(dc, "_SendDeadline", SlowStart)
    monkeypatch.setattr(dc, "time", SimpleNamespace(monotonic=lambda:clock[0],sleep=lambda _:None))
    w = dc.Windows.__new__(dc.Windows)
    w.capacity = w._slots = lambda *a, **kw:1
    def blocked(body):
        attempts.append(killed.wait(3.))
        raise BrokenPipeError()
    def late():
        clock[0] += 2.
    w.proc = SimpleNamespace(stdin=SimpleNamespace(write=blocked, flush=late), kill=killed.set)
    result = Pool([w]).run([draft()])
    assert attempts == [True] and result[0].state == "unconfirmed"
    killed.clear()
    w.proc.stdin.write = lambda body: attempts.append(True)
    result = Pool([w]).run([draft()])
    assert killed.is_set() and attempts == [True,True] and result[0].state == "unconfirmed"


def test_recovered_peer_drops_memory_reason_before_guard():
    from dual_compute import Mac
    d = draft()
    mac = Mac(None, [d.digest])
    probes = iter([0, 1])
    def capacity(ds):
        n = next(probes)
        mac.blocked = None if n else "peer_memory"
        return n
    mac.capacity = capacity
    result = Pool([mac], guard=lambda:False).run([d], seconds=2)
    assert result[0].reason == "guard"


def test_dead_windows_guest_is_replaced_only_for_independent_work(monkeypatch,tmp_path):
    from contextlib import nullcontext
    from concurrent.futures import Future
    from types import SimpleNamespace
    from test_dual_compute import BODY
    import hashlib
    import dual_compute as dc
    import dual_intake as op
    clock = [0.]
    made, sent = [], []
    policy = SimpleNamespace(actors=[], public=[], boot=None)
    monkeypatch.setattr(op.peer, "AutoPolicy", lambda _:policy)
    monkeypatch.setattr(op, "_formal_reserve", lambda *a,**kw:0)
    monkeypatch.setattr(op, "time", SimpleNamespace(monotonic=lambda:clock[0]))
    db = SimpleNamespace(read_tx=nullcontext)
    profile = tmp_path/"profile"
    profile.write_bytes(b"test")

    class Immediate:
        def submit(self, fn, *args):
            f = Future()
            f.set_result(fn(*args))
            return f

    class Local(dc.Windows):
        def __init__(self, *_):
            made.append(self)
            self.exit = None
            self.opened = clock[0]
            self.proc = SimpleNamespace(poll=lambda:self.exit)
            self.closed = False
        def capacity(self, ds): return 1
        def close(self): self.closed = True
        def run(self, ds, **kw):
            sent.append(ds[0].digest)
            if len(sent) == 1:
                self.exit = 1
                raise BrokenPipeError()
            return [Advice(self.name,"compiled")]

    monkeypatch.setattr(op, "Windows", Local)
    monkeypatch.setattr(op, "ThreadPoolExecutor", lambda **kw:nullcontext(Immediate()))
    first, second = draft(), draft(BODY+" ")
    with op._attach(SimpleNamespace(db=db),profile,profile,hashlib.sha256(b"test").hexdigest(),
                    "fixture", None,None,DispatchLog(tmp_path), live=lambda:True) as worker:
        worker.pool.guard = lambda: True
        worker.warm()
        worker.warm()
        from math_hub.draft_ledger import Grant
        db_conn = sqlite3.connect(":memory:")
        from math_hub.db_schema import SCHEMA_SQL
        db_conn.executescript(SCHEMA_SQL)
        db_conn.execute("CREATE TABLE exclusive_resource_requests(job_id,precheck_id)")
        db.write_tx = lambda:nullcontext(db_conn)
        worker.clear_for_advice = lambda:True
        items = {("owner","a"):first, ("owner","b"):second}
        def load_one(k):
            worker.loaded[k] = ()
            return items[k]
        worker.load = load_one
        def submit(*keys):
            worker.pending = {k:(clock[0],Grant(*k,items[k].digest,dc.time.monotonic()+90))
                              for k in keys}
            worker.run_once()
        assert made[0].supervised
        submit(("owner","a"))
        assert worker.ledger.snapshot()("owner","a")
        worker.warm()
        assert len(made)==1 and made[0].closed and made[0] not in worker.pool.hosts
        assert made[0] not in worker.pool.disabled
        clock[0] += op.peer.client.BACKOFF[0]+1
        worker.warm()
        worker.warm()
        submit(("owner","a"),("owner","b"))
        assert worker.ledger.snapshot()("owner","a")
        assert worker.ledger.seen(("owner","b")) and not worker.ledger.snapshot()("owner","b")
        db_conn.close()
        assert sent == [first.digest, second.digest]
        # Watchdog kill before the first byte can also leave a nonzero exit.
        made[-1].exit = 1
        worker.warm()
        assert made[-1].closed and made[-1] not in worker.pool.hosts


def test_expired_private_claim_is_unsent_and_mac_recovers(monkeypatch):
    from math_hub import draft_ledger
    from test_dual_compute import BODY, BOOT, Mac, Grant
    import dual_compute as dc
    from test_node_capacity import reply
    from types import SimpleNamespace
    clock = [0.]
    monkeypatch.setattr(draft_ledger,"time",SimpleNamespace(monotonic=lambda:clock[0]))
    monkeypatch.setattr(dc,"time",SimpleNamespace(monotonic=lambda:clock[0], time=dc.time.time))
    sent = []
    def send(packet, confirm):
        assert confirm()
        sent.append(packet)
        return reply(packet)
    mac = Mac(send,[],boot=BOOT)
    mac.capacity = lambda ds:1
    first, second = draft(),draft(BODY+" ")
    mac.grants = {id(d):(Grant("actor",aid,d.digest,expires),"actor",aid)
                  for d,aid,expires in [(first,"a",1.),(second,"b",3.)]}
    def claim(group):
        clock[0] = 2.
        return True
    pool = Pool([mac],claim=claim)
    assert pool.run([first])[0].state=="not_sent"
    assert mac not in pool.disabled and not sent
    assert pool.run([second])[0].state=="compiled"
    assert len(sent)==1


def test_supervised_guest_never_restarts_in_probe(monkeypatch):
    from types import SimpleNamespace
    from test_node_capacity import reply
    import dual_compute as dc
    d = draft()
    for age, status in [(0,0), (1681,None)]:
        win = dc.Windows.__new__(dc.Windows)
        win.supervised = True
        win.opened = dc.time.monotonic()-age
        win.proc = SimpleNamespace(poll=lambda:status)
        win.reserve_mb = lambda:0
        restarts = []
        win.close = lambda:restarts.append(True)
        mac = dc.Mac(reply,[d.digest])
        mac.capacity = lambda ds:1
        pool = Pool([win,mac])
        result = pool.run([d],seconds=2)
        assert not restarts and not pool.faults
        assert (result[0].host,result[0].state)==("mac","compiled")


def test_host_reason_only_attaches_to_probed_draft():
    from test_dual_compute import BODY
    from dual_compute import Mac
    local,remote = draft(),draft(BODY+" ")
    mac = Mac(None,[remote.digest])
    mac.blocked = "peer_memory"
    mac.capacity = lambda drafts:0
    results = Pool([Fake("windows",0),mac]).run([local,remote],seconds=.16)
    assert [r.reason for r in results] == ["admission_window","peer_memory"]
