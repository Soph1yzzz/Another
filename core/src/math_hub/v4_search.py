"""Bounded exact literal search for D2 global and trial-scoped views.

No tokenization, substring approximation, lookback cutoff or problem requirement.
A cursor identifies the last examined candidate, not the last positive match.
The original SQLite instr(lower(...),lower(?)) semantics are preserved.
"""
# Only static, internally selected identifiers are interpolated.
INDEX_SQL=(
    "CREATE INDEX IF NOT EXISTS idx_v4_strategy_global_order ON strategy_outcomes(created_at DESC,outcome_id)",
    "CREATE INDEX IF NOT EXISTS idx_v4_strategy_actor_order ON strategy_outcomes(actor_id,created_at DESC,outcome_id)",
    "CREATE INDEX IF NOT EXISTS idx_v4_artifact_kind_order ON artifacts(kind,created_at DESC,artifact_id)",
    "CREATE INDEX IF NOT EXISTS idx_v4_artifact_kind_actor_order ON artifacts(kind,actor_id,created_at DESC,artifact_id)",
    "CREATE INDEX IF NOT EXISTS idx_v4_trial_ref_role ON v4_trial_ref(trial_id,ref_kind,role,ref_id)",
)
INDEX_NAMES=tuple(sql.split()[5] for sql in INDEX_SQL)
REQUIRED_INDEX_NAMES=INDEX_NAMES+("idx_v4_strategy_problem_order","idx_v4_artifact_problem_kind_order")

def install_indexes(conn):
    for sql in INDEX_SQL:conn.execute(sql)

def indexes_present(conn,*,all_required=False):
    wanted=REQUIRED_INDEX_NAMES if all_required else INDEX_NAMES
    names={r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='index' AND name IN ("+
        ",".join("?" for _ in wanted)+")",wanted)}
    return names==set(wanted)


def window(conn,view,problem_id,actor_id,mine_only,trial,after,maximum):
    """Return <= maximum+1 short ordering keys. The extra key is lookahead.

    A small trial is driven by its exact reference PK rather than public history.
    Large trials use a bounded chronological index walk and exact membership
    filtering later. This preserves the same chronological order for every
    scope, including shared references.
    """
    composition=view=="composition"
    table,key=("artifacts","artifact_id") if composition else ("strategy_outcomes","outcome_id")
    clauses=[];params=[];index=None
    if composition:
        clauses.append("kind='lean_proof'")
    if trial is not None:
        refkind="artifact" if composition else "strategy"
        role="" if composition else " AND role='RESULT'"
        index_hint="" if composition else " INDEXED BY idx_v4_trial_ref_role"
        refs=conn.execute("SELECT ref_id FROM v4_trial_ref"+index_hint+
            " WHERE trial_id=? AND ref_kind=?"+role+" ORDER BY ref_id LIMIT ?",
            (trial["trial_id"],refkind,maximum+1)).fetchall()
        if len(refs)<=maximum:
            if not refs:return []
            clauses.append(key+" IN ("+",".join("?" for _ in refs)+")")
            params.extend(r[0] for r in refs)
            if problem_id is not None:
                clauses.append("problem_id=?");params.append(problem_id)
            if mine_only:
                clauses.append("actor_id=?");params.append(actor_id)
            if after:
                clauses.append("(created_at < ? OR (created_at=? AND "+key+">?))")
                params.extend((after[0],after[0],after[1]))
            return conn.execute("SELECT "+key+" AS search_id,created_at FROM "+table+
                " INDEXED BY sqlite_autoindex_"+table+"_1 WHERE "+" AND ".join(clauses)+" ORDER BY created_at DESC,"+key+
                " LIMIT ?",tuple(params)+(maximum+1,)).fetchall()
        # Every strategy RESULT is explicitly attributed to its trial and
        # same problem at insertion. Composition citations remain unrestricted
        # by inferred problem; an explicitly requested problem is still exact.
        if not composition and problem_id is None:problem_id=trial["problem_id"]
    if problem_id is not None:
        clauses.append("problem_id=?");params.append(problem_id)
        index="idx_v4_artifact_problem_kind_order" if composition else "idx_v4_strategy_problem_order"
        # Do not add an unindexed residual predicate to the raw LIMIT.
        # mine_only and exact trial membership are applied per candidate.
    elif mine_only:
        clauses.append("actor_id=?");params.append(actor_id)
        index="idx_v4_artifact_kind_actor_order" if composition else "idx_v4_strategy_actor_order"
    else:
        index="idx_v4_artifact_kind_order" if composition else "idx_v4_strategy_global_order"
    base="SELECT "+key+" AS search_id,created_at FROM "+table+" INDEXED BY "+index
    order=" ORDER BY created_at DESC,"+key+" LIMIT ?"
    def page(extra,values,cap):
        if cap<=0:return []
        where=clauses+extra
        return conn.execute(base+(" WHERE "+" AND ".join(where) if where else "")+order,
            tuple(params)+tuple(values)+(cap,)).fetchall()
    if after:
        # Two disjoint ranges force actual index seeks even for a million
        # rows sharing one timestamp. OR-based seeks may restart at the head.
        tied=page(["created_at=?",key+">?"],after,maximum+1)
        return tied+page(["created_at<?"],(after[0],),maximum+1-len(tied))
    return page([],(),maximum+1)


def match(conn,view,key,query,budget):
    """Exact original predicate, with field byte preflight before text search."""
    if view=="composition":
        sizes=conn.execute("""SELECT length(CAST(a.title AS BLOB)),
                length(CAST(c.title AS BLOB)),COALESCE(length(CAST(c.formal_statement AS BLOB)),0)
            FROM artifacts a CROSS JOIN claims c ON c.claim_id=a.claim_id
            WHERE a.artifact_id=? AND a.kind='lean_proof'""",(key,)).fetchone()
        if sizes is None:return None
        budget.add_bytes(sum(sizes))
        return conn.execute("""SELECT a.artifact_id,a.problem_id,a.claim_id,a.claim_version,a.title,a.content_hash,
                c.version AS current_version,a.actor_id,a.created_at,
                CASE WHEN a.claim_version=c.version THEN c.content_hash ELSE
                  (SELECT r.content_hash FROM claim_revisions r
                   WHERE r.claim_id=a.claim_id AND r.version=a.claim_version) END AS claim_hash
            FROM artifacts a CROSS JOIN claims c ON c.claim_id=a.claim_id
            WHERE a.artifact_id=? AND a.kind='lean_proof'
              AND (instr(lower(a.title),lower(?))>0 OR instr(lower(c.title),lower(?))>0
                   OR instr(lower(c.formal_statement),lower(?))>0)""",(key,query,query,query)).fetchone()
    sizes=conn.execute("""SELECT length(CAST(strategy AS BLOB)),length(CAST(findings AS BLOB)),
            length(CAST(limitations AS BLOB)) FROM strategy_outcomes WHERE outcome_id=?""",(key,)).fetchone()
    if sizes is None:return None
    budget.add_bytes(sum(sizes))
    return conn.execute("""SELECT s.outcome_id,s.problem_id,s.artifact_id,s.strategy,s.outcome,
            substr(s.findings,1,600) AS findings,substr(s.limitations,1,600) AS limitations,
            s.actor_id,s.created_at,fs.kind AS scope_kind,fs.scope_hash,fs.goal_id,fs.goal_rev,fs.trial_id
        FROM strategy_outcomes s LEFT JOIN v4_failure_scope fs ON fs.outcome_id=s.outcome_id
        WHERE s.outcome_id=?
          AND (instr(lower(s.strategy),lower(?))>0 OR instr(lower(s.findings),lower(?))>0
               OR instr(lower(s.limitations),lower(?))>0)""",(key,query,query,query)).fetchone()
