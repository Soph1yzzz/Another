"""Derived active dependency index; never mathematical evidence."""


def install(conn):
    exists=conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='verification_job_dependencies'").fetchone()
    conn.execute("""CREATE TABLE IF NOT EXISTS verification_job_dependencies (
        job_id TEXT NOT NULL REFERENCES verification_jobs(job_id) ON DELETE CASCADE,
        claim_id TEXT NOT NULL, version INTEGER NOT NULL, claim_hash TEXT NOT NULL,
        PRIMARY KEY(job_id,claim_id))""")
    conn.execute("""CREATE INDEX IF NOT EXISTS idx_verification_dep_exact
        ON verification_job_dependencies(claim_id,version,claim_hash,job_id)""")
    conn.execute("""CREATE INDEX IF NOT EXISTS idx_verification_active_exact
        ON verification_jobs(claim_id,claim_version,claim_hash,status)
        WHERE status IN ('QUEUED','RUNNING')""")
    def populate(source,job_id,status,snapshot):
        # Guard json_extract even on malformed legacy scalar values.
        obj="CASE WHEN dep.type='object' THEN dep.value ELSE '{}' END"
        return f"""INSERT OR REPLACE INTO verification_job_dependencies
            SELECT {job_id},dep.key,json_extract({obj},'$.version'),json_extract({obj},'$.hash')
            FROM {source}json_each(CASE WHEN json_valid({snapshot}) THEN {snapshot} ELSE '{{}}' END) dep
            WHERE {status} IN ('QUEUED','RUNNING') AND dep.type='object'
            AND typeof(dep.key)='text' AND json_type({obj},'$.version')='integer'
            AND json_type({obj},'$.hash')='text'"""
    statement=populate('','NEW.job_id','NEW.status','NEW.dependencies_snapshot_json')
    conn.execute(f"""CREATE TRIGGER IF NOT EXISTS verification_dep_insert
        AFTER INSERT ON verification_jobs BEGIN {statement}; END""")
    conn.execute(f"""CREATE TRIGGER IF NOT EXISTS verification_dep_update
        AFTER UPDATE OF status,dependencies_snapshot_json ON verification_jobs
        WHEN OLD.dependencies_snapshot_json IS NOT NEW.dependencies_snapshot_json
          OR (OLD.status IN ('QUEUED','RUNNING')) <> (NEW.status IN ('QUEUED','RUNNING'))
        BEGIN DELETE FROM verification_job_dependencies WHERE job_id=OLD.job_id;
        {statement}; END""")
    conn.execute("""CREATE TRIGGER IF NOT EXISTS verification_dep_delete
        AFTER DELETE ON verification_jobs BEGIN
        DELETE FROM verification_job_dependencies WHERE job_id=OLD.job_id; END""")
    if not exists:
        conn.execute(populate('verification_jobs j,','j.job_id','j.status','j.dependencies_snapshot_json'))
