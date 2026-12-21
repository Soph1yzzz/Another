"""Historical storage must be lossless, fail closed and remain reversible."""
import hashlib
import json
import pytest
from math_hub import archive_storage as storage, research_cycle as cycle
from math_hub.models import ConflictError
from test_v38_scheduling import hub, archive

def large_archive(hub):
    _,aid,_=archive(hub,251)
    with hub.db.write_tx() as c:
        row=c.execute("SELECT * FROM research_archives WHERE archive_id=?",(aid,)).fetchone()
        snap=json.loads(row["snapshot_json"])
        snap["historical_test_data"]="exact unicode "+chr(945)+chr(946)+chr(10)
        snap["historical_test_data"]*=5000
        raw=json.dumps(snap,ensure_ascii=False,sort_keys=True)
        c.execute("UPDATE research_archives SET snapshot_json=? WHERE archive_id=?",(raw,aid))
    return aid,raw

def test_roundtrip_full_manifest_pages_restore(hub):
    aid,raw=large_archive(hub)
    before=cycle.read_research_archive(hub,aid)
    with hub.db.write_tx() as c:
        row=c.execute("SELECT * FROM research_archives WHERE archive_id=?",(aid,)).fetchone()
        assert storage.compact(c,row)
        row=c.execute("SELECT * FROM research_archives WHERE archive_id=?",(aid,)).fetchone()
        assert not storage.compact(c,row)
        assert storage.raw_snapshot(c,row)==raw
    assert cycle.read_research_archive(hub,aid)==before
    manifest=cycle.read_research_archive(hub,aid,view="manifest")
    assert manifest["snapshot_sha256"]==hashlib.sha256(raw.encode()).hexdigest()
    assert "snapshot" not in manifest
    pages=[];offset=0
    while offset is not None:
        page=cycle.read_research_archive(hub,aid,view="page",offset=offset,limit=24000)
        pages.append(page["snapshot_json_page"])
        offset=page["next_snapshot_offset"]
    assert "".join(pages)==raw
    with hub.db.write_tx() as c:
        row=c.execute("SELECT * FROM research_archives WHERE archive_id=?",(aid,)).fetchone()
        assert storage.restore(c,row)
        assert c.execute("SELECT snapshot_json FROM research_archives WHERE archive_id=?",(aid,)).fetchone()[0]==raw
        assert not c.execute("SELECT 1 FROM archive_snapshot_payloads WHERE archive_id=?",(aid,)).fetchone()
    assert cycle.read_research_archive(hub,aid)==before

@pytest.mark.parametrize("damage",["bytes","missing","metadata","size","marker"])
def test_damage_fails_closed(hub,damage):
    aid,_=large_archive(hub)
    with hub.db.write_tx() as c:
        row=c.execute("SELECT * FROM research_archives WHERE archive_id=?",(aid,)).fetchone()
        assert storage.compact(c,row)
        if damage=="bytes":
            c.execute("UPDATE archive_snapshot_payloads SET compressed=X'00' WHERE archive_id=?",(aid,))
        elif damage=="missing":
            c.execute("DELETE FROM archive_snapshot_payloads WHERE archive_id=?",(aid,))
        else:
            envelope=json.loads(c.execute("SELECT snapshot_json FROM research_archives WHERE archive_id=?",(aid,)).fetchone()[0])
            if damage=="metadata": envelope["novelty"]={"classification":"fabricated"}
            elif damage=="marker": del envelope[storage.MARKER]
            else: envelope[storage.MARKER]["raw_bytes"]=storage.MAX_RAW+1
            c.execute("UPDATE research_archives SET snapshot_json=? WHERE archive_id=?",(json.dumps(envelope),aid))
    with pytest.raises(ConflictError):
        cycle.read_research_archive(hub,aid)


def test_opt_in_archive_write_and_mcp_contract(hub,monkeypatch):
    from math_hub import mcp_server
    from test_v38_scheduling import IDS
    monkeypatch.setenv("MATH_HUB_ARCHIVE_COMPRESS","1")
    _,aid,_=archive(hub,252)
    with hub.db.read_tx() as c:
        assert c.execute("SELECT 1 FROM archive_snapshot_payloads WHERE archive_id=?",(aid,)).fetchone()
    args=dict(actor_id=IDS[0],auth_token=IDS[0],session_id="test")
    def call(**kw):
        return mcp_server.dispatch_tool(hub,"read_research_archive",dict(archive_id=aid,**kw),**args)
    assert call()==cycle.read_research_archive(hub,aid)
    assert call(view="page",offset=0,limit=10)["next_snapshot_offset"]==10
    assert call(view="manifest")["snapshot_omitted"]
