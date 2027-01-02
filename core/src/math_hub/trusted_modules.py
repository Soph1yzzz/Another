"""Trusted, opt-in Lean module reuse. Never accepts worker-supplied binaries."""
from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path

from .db import canonical_json, sha256_text
from .trusted_profile import PROFILE_SHA256, current_profile

MODULE_RE = re.compile(r"HubDep_[0-9a-f]{64}")
DIGEST_RE = re.compile(r"[0-9a-f]{64}")


def imported_modules(policy_source):
    return list(dict.fromkeys(
        name for line in policy_source.splitlines()
        if re.match(r"^\s*import\s", line)
        for name in line.split()[1:] if MODULE_RE.fullmatch(name)))


def manifest_payload(namespace, key, hashes):
    return canonical_json({"kind":"another-trusted-lean-module-v1","namespace":namespace,
        "cache_key":key,"profile":PROFILE_SHA256,"hashes":hashes}).encode("utf-8")


def valid_hashes(name, hashes):
    allowed={name+".olean",name+".olean.private",name+".olean.server"}
    return (isinstance(hashes,dict) and name+".olean" in hashes and set(hashes)<=allowed
            and all(isinstance(v,str) and DIGEST_RE.fullmatch(v) for v in hashes.values()))


def resolve_public(conn, job, source, prepare, verify_signature, *, budget=None, fixed=None):
    """Exact signed source DAG, topological order; claims must be declared dependencies."""
    policy,_,_=prepare(source,job["target_declaration"],job["formal_statement"],permitted_modules=None)
    return _from_imports(conn,job,imported_modules(policy),prepare,verify_signature,budget=budget,fixed=fixed)


def _from_imports(conn,job,names,prepare,verify_signature,**kwargs):
    snapshot=json.loads(job["dependencies_snapshot_json"])
    allowed=set(json.loads(job["allowed_axioms_json"]))
    return resolve_public_modules(conn,names,snapshot,allowed,prepare,verify_signature,**kwargs)


def resolve_public_modules(conn,names,snapshot,allowed,prepare,verify_signature,*,budget=None,fixed=None):
    """Shared exact module selection; without a parent, result is candidate-only."""
    resolved={}
    visiting=set()
    def visit(name, permitted):
        if name in visiting: raise ValueError("Cyclic trusted module import")
        if len(visiting)+len(resolved)>=32 and name not in resolved:
            raise ValueError("Trusted module closure exceeds 32 modules; split composition")
        digest=name.removeprefix("HubDep_")
        # New searches remain bounded. An approval points to one exact
        # witness per module, even if newer witnesses have since arrived.
        sql="""SELECT e.*,length(CAST(a.content AS BLOB)) AS content_size,c.formal_statement,c.formal_status,c.version AS current_version,
            c.content_hash AS current_claim_hash FROM verification_evidence e
            JOIN artifacts a ON a.artifact_id=e.artifact_id
            JOIN claims c ON c.claim_id=e.claim_id WHERE e.artifact_hash=? AND e.verdict='FORMAL_VERIFIED'
            AND e.policy_version=4"""
        if fixed is not None:
            if not isinstance(fixed,dict) or not isinstance(fixed.get(name),str):
                raise ValueError("Missing fixed module evidence")
            candidates=conn.execute(sql+" AND e.evidence_id=?",(digest,fixed[name]))
        else:
            sql+=" ORDER BY e.created_at DESC,e.evidence_id DESC"
            candidates=conn.execute(sql+(" LIMIT 65" if budget is not None else ""),(digest,))
        selected=None
        for row in candidates:
            if budget is not None:budget(row)
            item=dict(row)
            item["content"]=conn.execute("SELECT content FROM artifacts WHERE artifact_id=?",(item["artifact_id"],)).fetchone()[0]
            pin=permitted.get(item["claim_id"])
            if (not pin or pin!={"version":item["claim_version"],"hash":item["claim_hash"]}
                or item["current_version"]!=item["claim_version"] or item["current_claim_hash"]!=item["claim_hash"]
                or item["formal_status"]!="FORMAL_VERIFIED" or sha256_text(item["content"])!=digest
                or not current_profile(item["toolchain_version"]) or not verify_signature(item)
                or json.loads(item["unauthorized_axioms_json"]) or not set(json.loads(item["axioms_used_json"]))<=allowed):
                continue
            dependencies=json.loads(item["dependencies_snapshot_json"])
            if any(snapshot.get(k)!=v for k,v in dependencies.items()):
                continue
            selected=(item,dependencies)
            break
        if selected is None:
            raise ValueError("Module "+name+" lacks current signed evidence for a declared exact dependency")
        item,dependencies=selected
        if name in resolved:
            if resolved[name]["evidence_id"]!=item["evidence_id"]:
                raise ValueError("Ambiguous module evidence for "+name)
            return
        visiting.add(name)
        policy,expected,checker=prepare(item["content"],item["target_declaration"],item["formal_statement"],
            module_name=name, permitted_modules=None)
        imports=imported_modules(policy)
        for child in imports:
            visit(child,dependencies)
        key=sha256_text(canonical_json({"module":name,"evidence_id":item["evidence_id"],
            "signature":item["signature_hmac"],"profile":PROFILE_SHA256,
            "imports":[resolved[x]["cache_key"] for x in imports]}))
        resolved[name]={"name":name,"cache_key":key,"evidence_id":item["evidence_id"],
            "source":item["content"],"expected":expected,"checker":checker,
            "target_declaration":item["target_declaration"],"axioms":json.loads(item["axioms_used_json"])}
        visiting.remove(name)
    for name in names:
        if not MODULE_RE.fullmatch(name):raise ValueError("Invalid module name")
        visit(name,snapshot)
    if sum(len(m["source"].encode("utf-8")) for m in resolved.values())>16*1024**2:
        raise ValueError("Trusted module closure exceeds source size limit; split composition")
    return list(resolved.values())



class ModuleCache:
    def __init__(self, db, signing_key):
        self.namespace=sha256_text(str(Path(db.db_path).resolve()))
        self.directory=Path(db.db_path).parent/"verifier-private"/"module-attestations-v1"
        self.signing_key=signing_key

    def resolve(self, conn, job, source, prepare, verify_signature):
        policy,_,_=prepare(source,job["target_declaration"],job["formal_statement"],permitted_modules=None)
        names=imported_modules(policy)
        if names and self.signing_key is None:
            raise ValueError("Trusted module imports require the real verifier signing key")
        modules=_from_imports(conn,job,names,prepare,verify_signature)
        for m in modules:
            m["cache_hashes"]=self.read_attestation(m["name"],m["cache_key"])
        return modules

    def read_attestation(self,name,key):
        try:
            obj=json.loads((self.directory/(key+".json")).read_text(encoding="utf-8"))
            hashes=obj["hashes"]
            if self.signing_key is None or not valid_hashes(name,hashes): return None
            self.signing_key.public_key().verify(bytes.fromhex(obj["signature"]),manifest_payload(self.namespace,key,hashes))
            return hashes
        except (OSError,ValueError,KeyError,TypeError):
            return None
        except Exception:
            # InvalidSignature (or an unavailable cryptographic backend): cache miss.
            return None

    def attest(self, modules, records):
        if self.signing_key is None: return
        by_key={m["cache_key"]:m for m in modules}
        for record in records:
            key=record.get("cache_key")
            m=by_key.get(key)
            hashes=record.get("hashes")
            if not m or not valid_hashes(m["name"],hashes): continue
            signature=self.signing_key.sign(manifest_payload(self.namespace,key,hashes)).hex()
            self.directory.mkdir(parents=True,exist_ok=True)
            fd,path=tempfile.mkstemp(prefix="attestation-",dir=self.directory)
            try:
                with os.fdopen(fd,"w",encoding="utf-8") as f:
                    f.write(canonical_json({"hashes":hashes,"signature":signature}))
                os.replace(path,self.directory/(key+".json"))
            finally:
                if os.path.exists(path): os.unlink(path)
