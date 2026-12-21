"""Advisory researcher allocation only; never an authentication or evidence policy."""
import json
import re
from pathlib import Path

def preferred_ids():
    try:
        config=json.loads(Path(__file__).with_suffix(".json").read_text(encoding="utf-8"))
        ids=config["proof_priority_actor_ids"]
        if config["schema"]!=1 or not isinstance(ids,list) or not all(isinstance(x,str) and re.fullmatch(r"gpt-[0-9a-f]{32}",x) for x in ids):
            return frozenset()
        return frozenset(ids)
    except (OSError,ValueError,KeyError,TypeError):
        return frozenset()

def proof_peers(conn,actor,at):
    from . import team
    if not team.enabled() or actor not in preferred_ids():
        return set()
    live=set(team.active(conn,at))-preferred_ids()
    # Presence is recent activity, not a guarantee of a free worker. Reserve
    # no exclusive work; require adequate complementary coverage.
    return live if len(live)>=2 else set()

def decorate(task,actor,peers,conn,at):
    from . import team
    if task.get("action")!="RESEARCH" or not team.enabled():
        return task
    preferred=preferred_ids()
    if actor not in preferred:
        if preferred.intersection(team.active(conn,at)):
            return {**task,"allocation_preference":"COMPLEMENTARY_RESEARCH","instruction":task.get("instruction","")+
                " Scheduling preference: coordinate a distinct complementary route, e.g. exact computation, faithful formalization, independent counterexample search or checking a proof bottleneck. If a new proof idea is promising, pursue it directly; do not wait for another model or treat its claims as authoritative."}
        return task
    if not peers:
        return task
    return {**task,"allocation_preference":"PROOF_CORE","instruction":task.get("instruction","")+
        " Scheduling preference: lead a distinct high-reasoning proof branch. Identify the decisive open lemma, derive the proof strategy or counterexample, test the hardest steps and preserve exact dependencies. Coordinate reproducible implementation, routine Lean translation and independent audits with peers; do not delegate away critical uncertainty. This is advisory, not exclusive: do any necessary work, never self-review, and keep all certification requirements unchanged."}
