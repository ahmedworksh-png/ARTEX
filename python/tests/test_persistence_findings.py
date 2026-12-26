from __future__ import annotations
import json
import os
import pytest
from artex.persistence import Database

@pytest.mark.asyncio
async def test_postgres_finding_store_round_trip_and_state_separation():
    dsn=os.getenv("ARTEX_TEST_POSTGRES_DSN","").strip()
    if not dsn:pytest.skip("ARTEX_TEST_POSTGRES_DSN is not configured")
    db=await Database.open(dsn,min_size=1,max_size=4); eid=tid=fid=0
    try:
        eid=await db.create_exploration("finding-store-test","domain parity")
        async with db.acquire() as c:
            tid=int(await c.fetchval("""INSERT INTO tasks(name,description,goal,exploration_id)
            VALUES('finding task','description','goal',$1) RETURNING id""",eid))
        nid=await db.exploration(eid).add_node("finding",{"summary":"x"},10,"confirmed","worker")
        store=db.finding_store()
        fid=await store.add_finding(tid,nid,"IDOR"," "," Moderate ","Title from summary","evidence","worker",[2,3])
        row=await store.get_finding(fid)
        assert row and row.name=="Title from summary" and row.severity=="medium"
        assert row.asset_ids==(2,3) and row.status=="pending" and row.report_state=="none"
        await store.set_verification(fid,"verified",3,"reproduced")
        assert await store.set_report_by_node_id(nid,"## Report")==1
        async with db.acquire() as c: await c.execute("UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1",fid)
        row=await store.get_finding(fid); assert row and row.report_stale
        result=await store.set_report_state(fid,"submitted")
        assert result.found and result.changed and result.previous=="none"
        previous,found=await store.patch_fields(fid,severity="CRITICAL",name="",vulnclass="BOLA")
        assert found and previous=="pending"
        async with db.acquire() as c:
            payload=await c.fetchval("SELECT payload FROM exploration_nodes WHERE id=$1",nid)
            if isinstance(payload, str): payload=json.loads(payload)
            values=await c.fetchrow("SELECT status,report_state,severity,name,vulnclass FROM findings WHERE id=$1",fid)
        assert values["status"]=="pending" and values["report_state"]=="submitted"
        assert values["severity"]=="critical" and values["name"]=="" and values["vulnclass"]=="BOLA"
        assert payload["report_state"]=="submitted" and payload["severity"]=="critical"
        assert payload["name"]=="" and payload["vulnclass"]=="BOLA"
        quality=(await store.finding_quality_by_node_id(tid))[nid]
        assert quality.verification_status=="verified" and quality.poe_level==3 and quality.report_stale
        meta=(await store.finding_meta_by_node_id(tid))[nid]
        assert meta.id==fid and meta.asset_ids==(2,3)
        batch=await store.set_report_states([fid,999999999,fid],"accepted")
        assert batch[0].changed and not batch[1].found and not batch[2].changed
        row=await store.get_finding(fid); assert row and row.report_state=="accepted" and row.status=="pending"
        with pytest.raises(ValueError): await store.set_verification(fid,"accepted",0,"")
        with pytest.raises(ValueError): await store.set_verification(fid,"verified",5,"")
        with pytest.raises(ValueError): await store.set_report_state(fid,"confirmed")
        with pytest.raises(LookupError): await store.set_verification(999999999,"verified",0,"")
    finally:
        async with db.acquire() as c:
            if fid: await c.execute("DELETE FROM findings WHERE id=$1",fid)
            if tid: await c.execute("DELETE FROM tasks WHERE id=$1",tid)
            if eid: await c.execute("DELETE FROM explorations WHERE id=$1",eid)
        await db.close()
