"""D2 resolver boundary tests. Synthetic signed fixture evidence, not Lean proofs."""
import pytest
from math_hub import v4_migration as migration
from math_hub.trusted_modules import ModuleCache,resolve_public,resolve_public_modules
from math_hub.verifier import _prepare_lean,verify_ed25519,public_key_path,private_key_path
from math_hub.db import canonical_json
from test_v400_d2_audit import hub,as_,_problem,_add_signed_evidence

def make(h,p,i,source=None,deps=(),**evidence):
    decl="t"+str(i)
    c=h.propose_claim(problem_id=p,title="claim "+str(i),statement="True",formal_statement="theorem "+decl+" : True",dependencies=list(deps),math_result_kind="PROOF_CANDIDATE",**as_(0))
    a=h.commit_result(problem_id=p,claim_id=c["claim_id"],kind="lean_proof",title=decl,content=source if source is not None else "theorem "+decl+" : True := trivial",**as_(0))
    ev,_=_add_signed_evidence(h,p,c["claim_id"],a["artifact_id"],decl,**evidence)
    return c,a,ev

def pin(c):return {"version":1,"hash":c["content_hash"]}
def name(a):return "HubDep_"+a["content_hash"]

def test_h04_exact_32_and_33_modules(hub):
    p=_problem(hub,"32 modules")
    migration.migrate(hub.db)
    items=[make(hub,p,i) for i in range(33)]
    pins={c["claim_id"]:pin(c) for c,a,e in items}
    names=[name(a) for c,a,e in items]
    verify=lambda e:verify_ed25519(public_key_path(hub.db),e)
    with hub.db.read_tx() as c:
        result=resolve_public_modules(c,names[:32],pins,{"propext"},_prepare_lean,verify)
        assert [m["evidence_id"] for m in result]==[e for _,_,e in items[:32]]
        with pytest.raises(ValueError,match="exceeds 32 modules"):
            resolve_public_modules(c,names,pins,{"propext"},_prepare_lean,verify)

def test_h04_source_size_exact_boundary(hub):
    p=_problem(hub,"source size")
    migration.migrate(hub.db)
    header="theorem t0 : True := trivial\n--"
    body=header+"x"*(16*1024**2-len(header))
    c,a,e=make(hub,p,0,body)
    d,b,f=make(hub,p,1,"theorem t1 : True := trivial")
    pins={c["claim_id"]:pin(c),d["claim_id"]:pin(d)}
    # Isolate byte accounting from Lean parser performance; signed identity
    # and actual UTF-8 source hashing still use the real resolver.
    def prepare(source,*args,**kw):return "", "", ""
    verify=lambda e:verify_ed25519(public_key_path(hub.db),e)
    with hub.db.read_tx() as conn:
        assert len(resolve_public_modules(conn,[name(a)],pins,{"propext"},prepare,verify)[0]["source"].encode())==16*1024**2
        with pytest.raises(ValueError,match="source size limit"):
            resolve_public_modules(conn,[name(a),name(b)],pins,{"propext"},prepare,verify)

def test_h07_ambiguous_same_module_across_parent_paths(hub):
    p=_problem(hub,"ambiguous module")
    migration.migrate(hub.db)
    # Both source artifacts have identical bytes, but belong to distinct exact
    # claims and evidence. Each enclosing parent permits only its own claim.
    same="theorem t0 : True := trivial"
    c,a,e=make(hub,p,0,same)
    d,b,f=make(hub,p,0,same)
    assert c["claim_id"]!=d["claim_id"] and name(a)==name(b)
    x,ax,ex=make(hub,p,1,"import "+name(a)+"\ntheorem t1 : True := t0",deps=[c["claim_id"]+"@1"])
    y,ay,ey=make(hub,p,2,"import "+name(b)+"\ntheorem t2 : True := t0",deps=[d["claim_id"]+"@1"])
    pins={z["claim_id"]:pin(z) for z in (c,d,x,y)}
    verify=lambda e:verify_ed25519(public_key_path(hub.db),e)
    job={"target_declaration":"parent","formal_statement":"theorem parent : True","dependencies_snapshot_json":canonical_json(pins),"allowed_axioms_json":'["propext"]'}
    source="import "+name(ax)+"\nimport "+name(ay)+"\ntheorem parent : True := trivial"
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    cache=ModuleCache(hub.db,Ed25519PrivateKey.from_private_bytes(private_key_path(hub.db).read_bytes()))
    with hub.db.read_tx() as conn:
        for fn in (lambda:resolve_public(conn,job,source,_prepare_lean,verify),lambda:cache.resolve(conn,job,source,_prepare_lean,verify)):
            with pytest.raises(ValueError,match="Ambiguous module evidence"):fn()
