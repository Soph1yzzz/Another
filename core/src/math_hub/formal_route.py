"""Optional operator policy for the serial worker. No researcher API or scheduler."""
import json,os,re,subprocess
from datetime import datetime,timezone
from pathlib import Path
from . import formal_node as fn
from .draft_ledger import DispatchLog

def _idle(home):
    s=json.loads((home/'status/trial-status.json').read_bytes())
    now=datetime.now(timezone.utc)
    age=lambda k:(now-datetime.fromisoformat(s[k])).total_seconds()
    return (not os.path.lexists(home/'drain') and s["state"]=="idle"
        and s["queue_depth"]==0 and not s["running"] and 0<=age("last_seen_at")<120
        and 0<=age("generated_at")<10 and s["memory_available_mib"]>10240+2560
        and s["cpu_temp_c"]<65)

def _send(folder,raw,budget,host):
    flags=['BatchMode=yes','StrictHostKeyChecking=yes','UpdateHostKeys=no',
           'UserKnownHostsFile='+str(folder/'known_hosts'),'HostKeyAlias=another-formal',
           'GlobalKnownHostsFile=none','IdentityAgent=none','IdentitiesOnly=yes','ControlPath=none',
           'ConnectTimeout=7','ClearAllForwardings=yes','ForwardAgent=no','RequestTTY=no']
    cmd=[str(Path(os.environ['SystemRoot'])/'System32/OpenSSH/ssh.exe'),'-F','none','-4','-T','-i',str(folder/'identity')]
    for flag in flags:cmd+=['-o',flag]
    r=subprocess.run(cmd+['another@'+host,'formal-once'],input=raw,
        capture_output=True,timeout=budget*5+175)
    fn.require(r.returncode==0)
    return r.stdout

def endpoint(db,stopping):
    """Return None on missing, foreign or broken operator settings. The ordinary Windows lane stays available."""
    try:
        host = os.environ.get("ANOTHER_FORMAL_HOST", "")
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", host):
            return None
        home=Path.home()/'.ssh/AnotherPrecheck'
        folder=Path.home()/'.ssh/AnotherFormal'
        policy=folder/'owner.json'
        if not policy.is_file():return None
        scope=DispatchLog.operator_dir(db.db_path)
        files=(policy,folder/'identity',folder/'known_hosts',scope/'policy.json')
        if not all(f.is_file() and f.resolve(strict=True)==f for f in files):return None
        raw=policy.read_bytes()
        cfg=json.loads(raw)
        if (cfg['operation']!='submitted-lean-verification' or scope.name!=cfg['db']
                or cfg['mode'] not in ('one','active') or type(cfg['actors'])!=list
                or not cfg['actors'] or not all(type(x)==str and x for x in cfg['actors'])
                or len(bytes.fromhex(cfg['public']))!=32 or len(bytes.fromhex(cfg['runner']))!=32
                or not cfg['boot'] or raw!=fn.encoded(cfg)):return None
        pilot=cfg['mode']=='one'
        used=folder/'pilot.used'
        if pilot and os.path.lexists(used):return None
        def live(*,admitting=True):
            return ((not admitting or (not stopping() and not os.path.lexists(home/'drain')))
                and not os.path.lexists(folder/'STOP')
                and policy.read_bytes()==raw and all(f.resolve(strict=True)==f for f in files))
        def enabled(n,j):
            if not live(admitting=False) or j['requested_by'] not in cfg['actors']:return False
            p=json.loads(files[-1].read_bytes())
            if p['private_boot']!=n.boot or type(p['actors'])!=list or j['requested_by'] not in p['actors']:return False
            ledger=DispatchLog.for_path(db.db_path)
            if ledger is None or ledger.path.parent!=scope:return False
            with ledger.open() as c:
                return not c.execute("""SELECT 1 FROM deliveries WHERE active=1 UNION ALL
                  SELECT 1 FROM hints WHERE (actor=? OR aid=?) AND state IN ('pending','taken') LIMIT 1""",
                  (j['requested_by'],j['artifact_id'])).fetchone()
        def send(packet,budget):
            fn.require(live() and _idle(home))
            if pilot:
                with used.open('xb') as f:
                    f.write(fn.digest(packet).encode())
                    f.flush()
                    os.fsync(f.fileno())
            fn.require(live())
            return _send(folder,packet,budget,host)
        if not live():return None
        return fn.Endpoint(bytes.fromhex(cfg['public']),cfg['boot'],cfg['runner'],enabled,send,lambda:live() and _idle(home))
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,AttributeError):
        return None


class Slot:
    """One optional remote calculation, driven by the existing worker tick."""
    def __init__(self,pool,verifier,stopping):
        self.pool,self.verifier,self.stopping=pool,verifier,stopping
        self.future=None

    def advance(self):
        try:
            return self._advance()
        except Exception as exc:
            # Never turn an infrastructure failure into a verdict, or
            # resubmit an uncertain request. Existing lease/HELD fencing applies.
            return {"status":"node_error","type":type(exc).__name__}

    def _advance(self):
        if self.future is not None:
            if not self.future.done():return None
            done,self.future=self.future,None
            # Leave the next scheduler turn free for exclusive work.
            return done.result()
        if self.stopping():return None
        node=endpoint(self.verifier.db,self.stopping)
        if node is None:return None
        if not node.ready():return None
        outcome=self.verifier.process_next_job(resource_filter="normal",
            formal_node_endpoint=node,stop_requested=self.stopping,node_pool=self.pool)
        if isinstance(outcome,dict):return outcome
        self.future=outcome
        return None

    def alongside(self, step, emit):
        """One Windows step. Refill only after a definite Mac completion."""
        from concurrent.futures import wait, FIRST_COMPLETED
        from .exclusive_resources import ACTIVE
        if self.future is None:
            return step()
        local = self.pool.submit(step)
        try:
            while self.future is not None:
                wait((local, self.future), return_when=FIRST_COMPLETED)
                if local.done():
                    break
                result = self.advance()
                if result is not None:
                    emit(result)
                if not isinstance(result, dict) or result.get("verdict") not in ("FORMAL_VERIFIED", "FAILED", "LOCAL_ONLY"):
                    break
                try:
                    if self.stopping():
                        break
                    with self.verifier.db.read_tx() as c:
                        if c.execute("SELECT 1 "+ACTIVE+" LIMIT 1").fetchone():
                            break
                except Exception:
                    break
                if local.done():
                    break
                immediate = self.advance()
                if immediate is not None:
                    emit(immediate)
                    break
        except Exception as exc:
            # The durable DB state remains authoritative if printing fails.
            import logging
            try:
                logging.getLogger(__name__).error("Mac completion reporting stopped: %s", type(exc).__name__)
            except Exception:
                pass
        finally:
            wait((local,))
        return local.result()
