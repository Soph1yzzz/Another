"""Run manually during maintenance; NEVER invoked by MCP."""
import argparse
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption
def provision(data):
    data=Path(data)
    public=data/"verifier_ed25519.pub"
    private=data/"verifier-private"/"ed25519.key"
    if public.exists() or private.exists(): raise RuntimeError("Key already exists; do not overwrite")
    private.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    k=Ed25519PrivateKey.generate()
    with private.open("xb") as f: f.write(k.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()))
    private.chmod(0o600)
    with public.open("xb") as f: f.write(k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw))
if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("data_dir")
    provision(p.parse_args().data_dir)
