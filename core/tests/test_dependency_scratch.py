"""Exercise the real Linux file and scratch-directory boundary with synthetic bytes."""
import os
from pathlib import Path
import subprocess
import sys

import pytest

SCRIPT = r"""
import hashlib, os, pathlib, sys, tempfile, stat
from contextlib import ExitStack
from unittest.mock import patch

Path = pathlib.Path
sys.path.insert(0, sys.argv[1])
import isolated_lean as v

with tempfile.TemporaryDirectory() as tmp, patch.object(v, 'linux_available_mb', return_value=16000):
    root = Path(tmp)
    specs = []
    for i in range(2):
        data = bytes([65 + i]) * 600000
        key = hashlib.sha256(data).hexdigest()
        name = 'HubDep_' + key
        folder = root / key
        folder.mkdir()
        path = folder / (name + '.olean')
        path.write_bytes(data)
        specs.append(dict(name=name, cache_key=key, cache_hashes={path.name: key}))

    def copy(stack):
        return v._ram_dependencies(stack, root, specs, 8192)

    with ExitStack() as stack:
        ram = copy(stack)
        assert ram and ram.parent == Path('/dev/shm')
        assert stat.S_IMODE(ram.stat().st_mode) == 0o700
        assert len(list(ram.iterdir())) == 2
        assert not (ram/path.name).samefile(path)
        path.write_bytes(b'tampered')
        assert (ram/path.name).read_bytes() == data
    assert not ram.exists()

    with ExitStack() as stack:
        assert copy(stack) is None
        path.write_bytes(data)
        with patch.object(v, 'RAM_COPY_MB', 1):
            assert copy(stack) is None  # files fit individually, not together
        with patch.object(v, 'linux_available_mb', return_value=9216):
            assert copy(stack) is None
        with patch.object(v, 'linux_available_mb', side_effect=[16000, 4096]):
            assert copy(stack) is None
        with patch.object(v.shutil, 'disk_usage', side_effect=OSError):
            assert copy(stack) is None
        path.unlink()
        path.symlink_to(root)
        assert copy(stack) is None
        specs[-1].pop('cache_hashes')
        assert copy(stack) is None
"""


def test_private_module_copy_on_tmpfs():
    helper = Path(__file__).resolve().parents[1] / "src/math_hub"
    if os.name == "nt":
        cmd = ["wsl", "-d", "Ubuntu", "--exec", "python3"]
        helper = "/mnt/" + str(helper)[0].lower() + str(helper)[2:].replace("\\", "/")
    elif sys.platform == "linux":
        cmd = [sys.executable]
    else:
        pytest.skip("The optional fast path requires Linux tmpfs")
    subprocess.run([*cmd, "-I", "-B", "-c", SCRIPT, str(helper)], check=True, timeout=45)
