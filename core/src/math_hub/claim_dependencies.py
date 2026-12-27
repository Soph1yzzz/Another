"""Historical revision selection and bounded, iterative claim graph traversal."""
from __future__ import annotations

import json
from typing import Any

from .models import ConflictError, NotFoundError
from .snapshot_reads import row as _row


def _pin_plan(root, order, children, stale, offset):
    """Plan only the visible side of an obsolete edge. A replacement can
    have entirely different dependencies. Never plan edits inside that old
    subtree unless it is also reached through an unchanged path.
    """
    # The validated snapshot is in DFS exit order, including shared nodes once.
    order.append(root)
    visible = {root}
    for parent in reversed(order):
        if parent in visible:
            visible.update(c for c in children.get(parent, ()) if c not in stale)

    layers = {}
    steps = []
    for parent in order:
        if parent not in visible:
            continue
        refs = sorted(children.get(parent, ()))
        old = [c for c in refs if c in stale]
        waiting = [c for c in refs if c in layers]
        if not old and not waiting:
            continue
        layer = 1 + max((layers[c] for c in waiting), default=0)
        layers[parent] = layer
        steps.append(dict(
            source=parent, layer=layer, waits_for_count=len(waiting), waits_for=waiting[:4],
            compare_count=len(old), compare=[dict(pinned=c, current=stale[c]) for c in old[:4]]))
    steps.sort(key=lambda step: (step["layer"], step["source"] or ""))
    end = offset + 16
    return dict(
        status="STALE_PINS", advisory_only=True, affected_count=len(steps),
        layer_count=layers[root], first_layer_count=sum(s["layer"] == 1 for s in steps),
        steps=steps[offset:end], offset=offset, next_offset=end if end < len(steps) else None,
        instruction="Compare exact revisions and proof scope first. Work from layer 1. "
                    "Null source denotes a proposal. Up to four examples per list. "
                    "Recheck the entire graph after each change. Preserve history and obtain "
                    "fresh independent reviews for revised targets before formal submission.")


class ClaimDependencies:
    @staticmethod
    def _legacy_version(conn, base, child, problem_id, history):
        """Recover bare edges from ordered creation/update events, never wall time."""
        def timeline(cid):
            if cid not in history:
                rows=conn.execute("""SELECT event_id,event_type,payload_json FROM events
                    WHERE problem_id=? AND entity_type='claim' AND entity_id=?
                    AND event_type IN ('CLAIM_PROPOSED','CONFLICT_BRANCHED','CLAIM_UPDATED')
                    ORDER BY event_id""",(problem_id,cid)).fetchall()
                versions=conn.execute("SELECT version FROM claim_revisions WHERE claim_id=? ORDER BY version",(cid,)).fetchall()
                if not rows or len(rows)!=len(versions):
                    raise ConflictError("Incomplete dependency history; explicit revision required")
                for i,(event,revision) in enumerate(zip(rows,versions),1):
                    payload=json.loads(event["payload_json"])
                    v=1 if event["event_type"]=="CONFLICT_BRANCHED" else payload.get("version") if isinstance(payload,dict) else None
                    if (i==1)==(event["event_type"]=="CLAIM_UPDATED") or type(v)!=int or v!=i or revision[0]!=i:
                        raise ConflictError("Ambiguous dependency history; explicit revision required")
                history[cid]=[r[0] for r in rows]
            return history[cid]
        from bisect import bisect_left
        cid,version=base
        order=timeline(cid)
        if not 1<=version<=len(order): raise ConflictError("Unknown dependency base")
        choice=bisect_left(timeline(child),order[version-1])
        if not choice: raise ConflictError("No dependency revision at base event")
        return choice

    def _pin_dependencies(self,conn,refs,problem_id,*,base=None):
        if not isinstance(refs,list): raise ValueError("Dependencies must be a list")
        out=[]
        history={}
        for ref in refs:
            if not isinstance(ref,str) or not ref or ref.count("@")>1: raise ValueError("Invalid dependency reference")
            cid,sep,version=ref.partition("@")
            row=conn.execute("SELECT version,problem_id FROM claims WHERE claim_id=?",(cid,)).fetchone()
            if row is None: raise NotFoundError("Dependency missing")
            if not sep and row["problem_id"]!=problem_id: raise ConflictError("Cross-problem dependency requires claim_id@version")
            if sep and (not version.isascii() or not version.isdecimal() or int(version)<1): raise ValueError("Invalid pinned dependency version")
            selected=int(version) if sep else (self._legacy_version(conn,base,cid,problem_id,history) if base else row["version"])
            out.append(cid+"@"+str(selected))
        return out

    def _walk_dependencies(
        self, conn, claim_id, problem_id, *, budget, proposed, revision_cache,
        stats, max_depth, MAX_DEPENDENCY_EDGES, MAX_DEPENDENCY_NODES, repair_offset=0,
    ) -> dict[str, Any]:
        # Only callers with a tighter, explicit evaluation budget limit depth.
        limit_depth = max_depth < MAX_DEPENDENCY_NODES - 1
        snapshot = {}
        visiting = set()
        heights = {}
        longest_child = {}
        history={}
        edges = 0
        children_by_pin = {} if stats is not None else None
        root_pin = None
        stale = {}
        stale_edges = []
        stale_count = 0
        def load(ref, parent_problem, base):
            if budget is not None:
                budget.add_candidate()
            cid, sep, version = ref.partition("@")
            if cid in visiting:
                raise ConflictError("Cyclic claim dependency")
            if sep and cid in snapshot and version.isdecimal() and int(version) == snapshot[cid]["version"]:
                return cid, None, None
            # Passed only by a single read snapshot of the Next queue. Never
            # reuse a legacy unversioned edge, a verdict, a height or a budget.
            cached = revision_cache.get(ref) if sep and revision_cache is not None else None
            if cached is not None:
                row, rev = cached
            else:
                row = _row(conn, "SELECT version,content_hash,dependencies_json,problem_id FROM claims WHERE claim_id=?", (cid,))
                if row is None:
                    raise NotFoundError("Dependency missing")
                if not sep and row["problem_id"] != parent_problem:
                    raise ConflictError("Cross-problem dependency requires claim_id@version")
                if sep:
                    if not version.isdecimal() or int(version) < 1:
                        raise ValueError("Invalid pinned dependency version")
                    rev = _row(conn, "SELECT version,content_hash,dependencies_json FROM claim_revisions WHERE claim_id=? AND version=?", (cid, int(version)))
                    if rev is None:
                        raise NotFoundError("Pinned dependency revision missing")
                elif base is not None:
                    selected=self._legacy_version(conn,base,cid,parent_problem,history)
                    rev=_row(conn, "SELECT version,content_hash,dependencies_json FROM claim_revisions WHERE claim_id=? AND version=?",(cid,selected))
                    if rev is None: raise ConflictError("Missing historical dependency")
                else:
                    rev = row
                if sep and revision_cache is not None and len(revision_cache) < 2048:
                    revision_cache[ref] = (row, rev)
            item = {"version": rev["version"], "hash": rev["content_hash"]}
            if cid in snapshot:
                if snapshot[cid] != item:
                    raise ConflictError("Conflicting dependency revisions")
                return cid, None, None
            if stats is not None and (row["version"], row["content_hash"]) != (rev["version"], rev["content_hash"]):
                stale[cid] = (rev["version"], row["version"])
            return cid, row, rev

        # Explicit DFS. An exit frame validates the longest path even if a
        # shared descendant was first reached by a shorter path.
        if proposed is not None:
            if claim_id is not None or any("@" not in r for r in proposed):
                raise ValueError("Expected a new claim with pinned dependencies")
            roots = proposed
            visiting.add(None)
        else:
            roots = [claim_id]
        if len(roots) > MAX_DEPENDENCY_EDGES:
            raise ConflictError("Dependency edge budget exceeded")
        stack = [(iter(roots), problem_id, None, None, 0)]
        while stack:
            it, parent, base, item, height = stack[-1]
            ref = next(it, None)
            if ref is None:
                stack.pop()
                if base is not None:
                    cid = base[0]
                    visiting.remove(cid)
                    heights[cid] = height
                    if cid != claim_id:
                        snapshot[cid] = item
                if not stack:
                    break
                child_height = height
            else:
                edges += 1
                if edges > MAX_DEPENDENCY_EDGES + int(proposed is None):
                    raise ConflictError("Dependency edge budget exceeded")
                cid, row, rev = load(ref, parent, base)
                if children_by_pin is not None:
                    # Include memo hits so a shared edge cannot disappear from the plan.
                    version = rev["version"] if rev is not None else snapshot[cid]["version"]
                    child_pin = f"{cid}@{version}"
                    if base is None and proposed is None:
                        root_pin = child_pin
                    else:
                        parent_pin = f"{base[0]}@{base[1]}" if base else None
                        children_by_pin.setdefault(parent_pin, set()).add(child_pin)
                # The same stale revision may be pinned by several parents.
                # Report a bounded sample, including edges that hit the memo.
                if stats is not None and cid in stale:
                    stale_count += 1
                    if len(stale_edges) < 16:
                        pinned, current = stale[cid]
                        stale_edges.append(dict(pinned=f"{cid}@{pinned}", current=f"{cid}@{current}",
                                                via=f"{base[0]}@{base[1]}" if base else None))
                if limit_depth and len(visiting) > max_depth:
                    raise ConflictError(f"Dependency depth limit {max_depth} exceeded at {cid}")
                if row is not None:
                    if len(heights) + len(visiting) >= MAX_DEPENDENCY_NODES:
                        raise ConflictError("Dependency node budget exceeded")
                    children = json.loads(rev["dependencies_json"])
                    if not isinstance(children,list) or any(not isinstance(z,str) or not z for z in children):
                        raise ConflictError("Invalid stored dependency")
                    visiting.add(cid)
                    stack.append((iter(children),row["problem_id"],(cid,rev["version"]),
                                  {"version":rev["version"],"hash":rev["content_hash"]},0))
                    continue
                child_height = heights[cid]
            # The outer iterator for a real root is not itself a claim.
            if len(stack)==1 and proposed is None:
                continue
            frame=stack[-1]
            longest=max(frame[4],child_height+1)
            if limit_depth and longest > max_depth:
                raise ConflictError(f"Dependency depth limit {max_depth} exceeded via {cid}")
            if stats is not None and longest > frame[4]:
                longest_child[frame[2][0] if frame[2] is not None else None] = cid
            stack[-1]=(*frame[:4],longest)
        if stats is not None:
            if stale:
                order = [f"{cid}@{pin['version']}" for cid, pin in snapshot.items()]
                changed = {f"{cid}@{v}": f"{cid}@{current}" for cid,(v,current) in stale.items()}
                stats["repair_plan"] = _pin_plan(root_pin, order, children_by_pin, changed, repair_offset)
            path=[]
            current=claim_id
            while current in longest_child:
                current=longest_child[current]
                path.append(f"{current}@{snapshot[current]['version']}")
            stats.update(depth=len(path),longest_path=path,edges=edges-int(proposed is None),
                         stale_pin_count=len(stale), stale_edge_count=stale_count, stale_edges=stale_edges,
                         max_nodes=MAX_DEPENDENCY_NODES,max_edges=MAX_DEPENDENCY_EDGES)
        return snapshot
