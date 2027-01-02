"""Bounded production timing. Never retain SQL, parameters, handles or errors."""
import os, sys, time, json, sqlite3
from pathlib import Path
from contextlib import contextmanager
from contextvars import ContextVar
import re
from . import observe

_ref = ContextVar("gateway_call_ref", default=None)


_tool = ContextVar("public_tool", default="other")
_tracked = ContextVar("production_dispatch", default=False)
_activity = ContextVar("dispatch_activity",default=None)


def next_progress(*, idle=None, retry=False, page=None, complete=False):
    """Bounded diagnostics only. Never infer a receipt from these counters."""
    info = _activity.get()
    if info is None or _tool.get() != 'next_research_problem':
        return
    if idle is not None:
        info["next_idle"] = bool(idle)
    if retry:
        info["next_retries"] = info.get("next_retries", 0) + 1
    if page is not None:
        info["next_pages"] = info.get("next_pages", 0) + 1
        info["next_cached"] = info.get("next_cached", 0) + len(page)
        info["next_max_page"] = max(info.get("next_max_page", 0), len(page))
    if complete:
        info["next_result_committed"] = True


def bind_worker(actor):
    import hashlib
    item=_activity.get()
    if item is not None and isinstance(actor,str) and re.fullmatch(r"(?:neon|gpt)-[a-f0-9]{32}",actor):
        item["researcher"]=hashlib.sha256(actor.encode()).hexdigest()[:16]
        if _tracked.get():
            _boundary(_ref.get(), _tool.get(), "identity_bound", researcher=item["researcher"])


def _boundary(ref, operation, stage, **details):
    try:
        record = dict(at_ms=time.time_ns()//1000000, pid=os.getpid(),
                      call_ref=ref, op=operation, stage=stage, **details)
        if _LOG == observe.ROOT/"tx":
            observe.submit("dispatch",record)
            return
        # Explicitly redirected unit-test fixture.
        _LOG.mkdir(exist_ok=True,parents=True)
        path=_LOG/time.strftime("dispatch-%Y%m%d.jsonl")
        with path.open("a", encoding="ascii") as stream:
            stream.write(json.dumps(record, separators=(",", ":")) + "\n")
    except Exception:
        pass


def search_stage(name, started, *, count=None):
    try:
        info=_activity.get()
        if info is None or name not in ("lookup","index","coverage","metadata","exclusions","plan",
                                        "sql","retry_sql","titles","direct","accelerated"):
            return
        info["search_"+name+"_ms"]=round(1000*(time.perf_counter()-started),3)
        if count is not None:
            info["search_"+name+"_count"]=int(count)
    except Exception:
        pass


def trace_output(meta,path,encode,flush):
    ref = meta.get("another/call_ref") if isinstance(meta,dict) else None
    if (isinstance(ref,str) and re.fullmatch(r"[a-f0-9]{8}:[1-9][0-9]{0,13}",ref)
            and Path(path).absolute()==_ROOT/"data"/"research_hub.db"):
        _boundary(ref,"stdio","reply_flushed",encode_ms=round(encode*1000,2),
                  write_flush_ms=round(flush*1000,2))


@contextmanager
def trace_dispatch(meta, name, path):
    # Gateway-only correlation, never an authorization or receipt signal.
    ref = meta.get("another/call_ref") if isinstance(meta, dict) else None
    if not isinstance(ref, str) or not re.fullmatch(r"[a-f0-9]{8}:[1-9][0-9]{0,13}",ref):
        yield
        return
    token = _ref.set(ref)
    track = Path(path).absolute() == _ROOT / "data" / "research_hub.db"
    from .mcp_server import V4_TOOLS
    if not isinstance(name,str) or not any(t["name"]==name for t in V4_TOOLS):
        name="other"
    info={"transaction":"UNKNOWN"}
    scope=_activity.set(info)
    tracked=_tracked.set(track)
    operation=_tool.set(name)
    start=time.perf_counter()
    try:
        if track:
            _boundary(ref, name, "dispatch_enter")
        try:
            yield
        except BaseException as exc:
            reason = getattr(exc, "reason_code", None)
            if type(reason) is str and reason in {
                "SEARCH_BUDGET_EXCEEDED",
                "WORKER_HANDLE_REJECTED", "WORKER_HANDLE_MISSING",
                "WORKER_NOT_ENROLLED", "FAMILY_AUTH_REJECTED",
            }:
                info["reason"] = reason
            info["elapsed_ms"]=round((time.perf_counter()-start)*1000,2)
            if info["transaction"] == "IN_PROGRESS":
                info["transaction"]="UNKNOWN"
            if isinstance(exc,sqlite3.Error):
                info["sqlite_code"]=getattr(exc,"sqlite_errorcode",None)
                exc.hub_transaction=info["transaction"]
            if track:
                # Log a fixed category, never copy exception text.
                code = str(exc).partition(":")[0] if isinstance(exc, ValueError) or type(exc).__name__ in ("ConflictError","BudgetExpired") else ""
                if code in {"SEARCH_BUDGET_EXCEEDED","VERIFICATION_SNAPSHOT_CHANGED","NEXT_SNAPSHOT_CHANGED","ARCHIVE_SNAPSHOT_CHANGED","UPLOAD_SNAPSHOT_CHANGED",
                            "NEXT_PREPARE_BUDGET","NEXT_LANE_BUDGET","NEXT_ADMISSION_BUDGET",
                            "Upload idempotency conflict","Invalid declaration","Invalid formal statement",
                            "Invalid expected_bytes","Unknown or expired upload","Precheck quota exceeded"}:
                    info["reason"]=code
                _boundary(ref, name, "dispatch_raised",failure=type(exc).__name__,**info)
            raise
        else:
            if track:
                _boundary(ref, name, "dispatch_returned",elapsed_ms=round((time.perf_counter()-start)*1000,2),**info)
    finally:
        _tool.reset(operation)
        _tracked.reset(tracked)
        _activity.reset(scope)
        _ref.reset(token)


_ROOT = Path(__file__).resolve().parents[2]
_LOG = _ROOT / 'data' / 'diagnostics' / 'tx'
def _origin():
    frame=sys._getframe(2)
    site=op=''
    while frame:
        if frame.f_globals.get('__package__')==__package__:
            name=frame.f_code.co_name
            if not site and name not in ('write_tx','read_tx','prepared_write_tx','_connect'):
                site=name
            if name=='dispatch_tool':
                key=frame.f_locals.get('name')
                if isinstance(key,str) and key in (frame.f_globals.get('WRITES',frozenset()) | {'search_research_knowledge','get_research_identity','read_artifact_attachment','read_lean_precheck','list_artifacts','get_verification_profile','read_artifact','read_state','get_lane_target'}): op=key
            if name in ('process_next_job','process_next','_finalize_job','commit_result','search_research_knowledge','run_stdio_server') and not op:op=name
        frame=frame.f_back
    return site,op or site

class Timed(sqlite3.Connection):
    def _begin(self):
        self._trace = _tracked.get()
        self._started=time.perf_counter()
        self._at=time.time_ns()//1000000
        self._site,self._op=_origin()
        self._rows=[]
        self._lock=None
        self._holds=[]
        self._locks=[]
        self._sql_stats={}
        self._read_entered=False
        self._slow_sites={}
        self._omitted=0
    def _mark(self,kind,start,line,err=None):
        stop=time.perf_counter()
        info=_activity.get()
        if info is not None and kind in {"BEGIN_WRITE", "COMMIT", "ROLLBACK"}:
            from .mcp_catalog import WRITES
            # Only the business transaction can describe this attempt.
            # In particular, authentication may commit its own connection.
            primary = self._site == self._op or (
                self._site, self._op
            ) == ("_queue_verification", "request_verification")
            if primary and self._op in WRITES:
                if kind == "BEGIN_WRITE":
                    info["transaction"] = "NOT_STARTED" if err else "IN_PROGRESS"
                    info["begin_wait_ms"] = round((stop-start)*1000, 2)
                elif self._lock is not None:
                    info["transaction"] = ("UNKNOWN" if err else
                        "TX_COMMITTED" if kind == "COMMIT" else "ROLLED_BACK")
                    info["write_hold_ms"] = round((stop-self._lock)*1000, 2)
                if self._trace and (kind == "COMMIT" or err):
                    # Survives a lost reply when the sink has flushed. This
                    # is telemetry only, never a substitute for a receipt.
                    _boundary(_ref.get(), self._op, "write_boundary", **info)
        if kind=='BEGIN_WRITE' and err is None:self._lock=stop
        # execute() duration excludes later fetches. Keep separate from total.
        try:
            # Keep the slowest sites even beyond the first 32 aggregates.
            if stop-start>=0.020:
                module=sys._getframe(2).f_globals.get("__name__","")
                if not re.fullmatch(r"math_hub[.][a-z0-9_]{1,48}", module):
                    module="other"
                site=(module,kind,line)
                self._slow_sites[site]=max(self._slow_sites.get(site,0),round((stop-start)*1000000))
                if len(self._slow_sites)>8:
                    del self._slow_sites[min(self._slow_sites,key=self._slow_sites.get)]
            key=(kind,line)
            if key in self._sql_stats or len(self._sql_stats)<32:
                entry=self._sql_stats.setdefault(key,[0,0,0])
                us=round((stop-start)*1000000)
                entry[0]+=1
                entry[1]+=us
                entry[2]=max(entry[2],us)
            else:
                self._omitted+=1
        except Exception:
            pass
        if kind in ('BEGIN_WRITE','BEGIN','COMMIT','ROLLBACK') or stop-start>=0.020 or err:
            self._rows.append([kind,line,round((start-self._started)*1000,2),round((stop-start)*1000,2),err])
        if kind in ('COMMIT','ROLLBACK') and not err and self._lock is not None:
            self._holds.append(round((stop-self._lock)*1000,2))
            self._locks.append([round((self._lock-self._started)*1000,3),self._holds[-1],kind])
            self._lock=None
    def execute(self,sql,*args,**kwargs):
        kind=sql.lstrip()[:12].split(None,1)[0].upper().rstrip(';') if sql.strip() else ''
        if kind not in ('SELECT','INSERT','UPDATE','DELETE','BEGIN','COMMIT','ROLLBACK','PRAGMA','WITH'):kind='OTHER'
        if kind=='BEGIN' and 'IMMEDIATE' in sql.upper():kind='BEGIN_WRITE'
        line=sys._getframe(1).f_lineno
        if (self._trace and kind in ("SELECT", "WITH") and
                self._site in ("list_artifacts", "search_research_knowledge", "read_state") and
                self._site == _tool.get() and not self._read_entered):
            self._read_entered=True
            # A killed backend cannot emit close timings. Record only the
            # first query location, never statement text, bindings or rows.
            _boundary(_ref.get(), self._site, "read_query_enter", line=line, kind=kind)
        t=time.perf_counter()
        try:res=super().execute(sql,*args,**kwargs)
        except Exception as exc:
            self._mark(kind,t,line,type(exc).__name__)
            raise
        self._mark(kind,t,line)
        return res
    def commit(self):
        t=time.perf_counter()
        try:
            result = super().commit()
        except BaseException as exc:
            self._mark("COMMIT", t, 0, type(exc).__name__)
            raise
        self._mark("COMMIT", t, 0, "pending" if self.in_transaction else None)
        return result
    def rollback(self):
        t=time.perf_counter()
        try:return super().rollback()
        finally:self._mark('ROLLBACK',t,0,'pending' if self.in_transaction else None)
    def close(self):
        if not hasattr(self,'_rows'):return super().close()
        end=time.perf_counter()
        super().close()
        close_ms=round((time.perf_counter()-end)*1000,2)
        try:
            total=round((end-self._started)*1000,2)
            if total+close_ms<20 and self._op!='search_research_knowledge' and not any(r[0]=='BEGIN_WRITE' or r[4] for r in self._rows):return
            record=dict(at_ms=self._at,pid=os.getpid(),call_ref=_ref.get(),
                site=self._site,op=self._op,total_ms=total,close_ms=close_ms,
                hold_ms=self._holds,lock_windows=self._locks,open_at_close=self._lock is not None,
                wait_ms=[r[3] for r in self._rows if r[0]=='BEGIN_WRITE'],
                steps=self._rows[:10]+self._rows[10:][-3:],steps_omitted=max(0,len(self._rows)-13),
                execute_us=[[k,n,*v] for (k,n),v in self._sql_stats.items()],
                slow_sites_us=[[m,k,n,us] for (m,k,n),us in self._slow_sites.items()],
                execute_omitted=self._omitted)
            if _LOG == observe.ROOT/"tx":
                observe.submit("timing",record)
            else:
                _LOG.mkdir(exist_ok=True,parents=True)
                with (_LOG/time.strftime("timing-%Y%m%d.jsonl")).open("a",encoding="ascii") as f:
                    f.write(json.dumps(record,separators=(",",":"))+"\n")
        except Exception:pass
        finally:del self._rows
