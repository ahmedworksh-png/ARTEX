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



@pytest.mark.asyncio
async def test_postgres_finding_list_filters_search_and_pagination():
    from artex.persistence.findings import FindingFilter

    dsn = os.getenv("ARTEX_TEST_POSTGRES_DSN", "").strip()
    if not dsn:
        pytest.skip("ARTEX_TEST_POSTGRES_DSN is not configured")

    db = await Database.open(dsn, min_size=1, max_size=4)
    eid = tid = 0
    finding_ids: list[int] = []
    try:
        eid = await db.create_exploration("finding-list-test", "filtered paging")
        async with db.acquire() as c:
            tid = int(await c.fetchval(
                """INSERT INTO tasks(name,description,goal,exploration_id)
                   VALUES ('finding list task','list description','list goal',$1)
                   RETURNING id""", eid
            ))
        store = db.finding_store()
        cases = [
            ("IDOR", "high", "literal needle%_exact marker", "finding-one"),
            ("XSS", "critical", "needleABexact decoy", "finding-two"),
            ("SQLi", " Moderate ", "ordinary third record", "finding-three"),
        ]
        for vulnclass, severity, summary, label in cases:
            node_id = await db.exploration(eid).add_node(
                "finding", {"summary": summary}, 10, "confirmed", "worker"
            )
            finding_id = await store.add_finding(
                tid, node_id, vulnclass, label, severity, summary, "proof", "worker"
            )
            finding_ids.append(finding_id)
        # Make the human disposition independent for filter coverage.
        async with db.acquire() as c:
            await c.execute("UPDATE findings SET status='confirmed' WHERE id=$1", finding_ids[0])
            await c.execute("UPDATE findings SET status='pending' WHERE id=$1", finding_ids[1])
            await c.execute("UPDATE findings SET report_state='submitted' WHERE id=$1", finding_ids[2])
            await c.execute("UPDATE findings SET report_state='accepted' WHERE id=$1", finding_ids[0])

        exact = await store.list_page(FindingFilter(query="needle%_exact"))
        assert exact.total == 1
        assert [item.id for item in exact.items] == [finding_ids[0]]

        severity = await store.list_page(FindingFilter(severity="medium"))
        assert severity.total == 1 and severity.items[0].id == finding_ids[2]

        combined = await store.list_page(FindingFilter(
            status="confirmed", vulnclass="IDOR", task_id=tid
        ))
        assert combined.total == 1 and combined.items[0].id == finding_ids[0]

        ranked = await store.list_page(FindingFilter(sort="severity"), page=1, page_size=2)
        assert ranked.total == 3
        assert [item.id for item in ranked.items] == [finding_ids[1], finding_ids[0]]
        last = await store.list_page(FindingFilter(sort="severity"), page=2, page_size=2)
        assert [item.id for item in last.items] == [finding_ids[2]]
        beyond = await store.list_page(FindingFilter(), page=99, page_size=2)
        assert beyond.total == 3 and beyond.items == ()

        limited = await store.list_filtered(FindingFilter(sort="severity"), limit=2)
        assert [item.id for item in limited] == [finding_ids[1], finding_ids[0]]
        no_severity = await store.list_page(FindingFilter(severity="   "))
        assert no_severity.total == 0 and no_severity.items == ()

        # A record without a task is grouped with any record whose task was deleted.
        orphan_id = await store.add_finding(
            0, 0, "XSS", "unassigned", "low", "unassigned summary", "proof", "worker"
        )
        finding_ids.append(orphan_id)
        grouped = await store.group_page(FindingFilter(), page=1, page_size=10)
        assert grouped.total_groups == 2 and grouped.total_findings == 4
        by_task = {group.task_id: group for group in grouped.groups}
        task_group = by_task[tid]
        assert task_group.count == 3
        assert (task_group.critical, task_group.high, task_group.medium, task_group.low) == (1, 1, 1, 0)
        unassigned_group = by_task[None]
        assert unassigned_group.count == 1 and unassigned_group.low == 1

        group_page_one = await store.group_page(FindingFilter(), page=1, page_size=1)
        group_page_two = await store.group_page(FindingFilter(), page=2, page_size=1)
        assert group_page_one.total_groups == group_page_two.total_groups == 2
        assert group_page_one.total_findings == group_page_two.total_findings == 4
        assert len(group_page_one.groups) == len(group_page_two.groups) == 1
        group_beyond = await store.group_page(FindingFilter(), page=99, page_size=1)
        assert group_beyond.groups == () and group_beyond.total_groups == 2

        idor_groups = await store.group_page(FindingFilter(vulnclass="IDOR"))
        assert idor_groups.total_groups == 1 and idor_groups.total_findings == 1
        assert idor_groups.groups[0].task_id == tid and idor_groups.groups[0].count == 1

        dashboard = await store.stats()
        assert (dashboard.total, dashboard.pending, dashboard.submitted, dashboard.accepted) == (4, 3, 1, 1)
        assert (dashboard.critical, dashboard.high, dashboard.medium, dashboard.low) == (1, 1, 1, 1)
        assert dashboard.vuln_classes == ("IDOR", "SQLi", "XSS")
        assert len(dashboard.tasks) == 1
        assert dashboard.tasks[0].id == tid and dashboard.tasks[0].count == 3

        narrowed = await store.stats(FindingFilter(query="needle%_exact"))
        assert (narrowed.total, narrowed.accepted, narrowed.high) == (1, 1, 1)
        assert narrowed.vuln_classes == ("IDOR",)
        assert len(narrowed.tasks) == 1 and narrowed.tasks[0].count == 1

        unassigned_stats = await store.stats(FindingFilter(task_id="__unassigned__"))
        assert unassigned_stats.total == 1 and unassigned_stats.low == 1
        assert unassigned_stats.tasks == ()

    finally:
        async with db.acquire() as c:
            if finding_ids:
                await c.execute("DELETE FROM findings WHERE id = ANY($1::bigint[])", finding_ids)
            if tid:
                await c.execute("DELETE FROM tasks WHERE id=$1", tid)
            if eid:
                await c.execute("DELETE FROM explorations WHERE id=$1", eid)
        await db.close()
