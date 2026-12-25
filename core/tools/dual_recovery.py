"""Offline reconciliation. No retries, user handles, verification or hub writes."""
import subprocess
import time
from pathlib import Path

from dual_compute import peer
from math_hub.draft_ledger import DispatchLog


def wsl_idle(distro):
    folder = Path(__file__).resolve().parents[1]/"src/math_hub"
    guest = "/mnt/"+folder.drive[0].lower()+"/"+folder.as_posix()[3:]
    script = """
import os,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from resource_reservations import reserve_maintenance
slots=reserve_maintenance(Path.home())
if not slots:sys.exit(1)
for path in Path('/proc').glob('[0-9]*/cmdline'):
    try:
        if path.stat().st_uid==os.getuid() and any(
                arg.endswith(b'/dual_guest.py') for arg in path.read_bytes().split(b'\\0')):
            sys.exit(1)
    except FileNotFoundError:
        pass
"""
    return subprocess.run(["wsl.exe","-d",distro,"--exec","/usr/bin/python3","-I","-B",
                           "-c",script,guest],timeout=20,capture_output=True).returncode==0


def recover(folder, public_config, pin, *, distro="Ubuntu"):
    """After stopping the dispatcher, use the original public idle probe.
    It checks the same permit and systemd unit as the private forced command.
    """
    import hashlib
    def stopped():
        def send(msg):
            if hashlib.sha256(Path(public_config).read_bytes()).hexdigest()!=pin:
                raise ValueError("Unpinned idle probe")
            return peer.client.exchange(public_config,msg,advisory=True)
        # Drain packets admitted immediately before the crash, including the
        # 75s envelope, then require *positive* local and remote idle checks.
        if not wsl_idle(distro):
            return False
        deadline=time.monotonic()+100
        while time.monotonic()<deadline:
            time.sleep(min(2,max(0,deadline-time.monotonic())))
        info=peer.probe(send,[],after=int(time.time())-1)
        return info["slots"]==0 and wsl_idle(distro)
    return DispatchLog(folder).reconcile(stopped)
