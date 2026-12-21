---- MODULE FinalizationAsync ----
EXTENDS Naturals
CONSTANT MaxRevision
VARIABLES rev, dep, lane, audit, formal, formalDep, alignment, rejected, published, jobRev, jobDep
vars == <<rev,dep,lane,audit,formal,formalDep,alignment,rejected,published,jobRev,jobDep>>
Init == /\ rev=1 /\ dep=1 /\ lane=0 /\ audit=0 /\ formal=0
        /\ formalDep=0 /\ alignment=0 /\ rejected=FALSE /\ published=FALSE
        /\ jobRev=0 /\ jobDep=0
Lane(actor) == /\ actor="lane" /\ ~rejected /\ lane'=rev
               /\ UNCHANGED <<rev,dep,audit,formal,formalDep,alignment,rejected,published,jobRev,jobDep>>
Audit(actor) == /\ actor="auditor" /\ lane=rev /\ ~rejected /\ audit'=rev
                /\ UNCHANGED <<rev,dep,lane,formal,formalDep,alignment,rejected,published,jobRev,jobDep>>
QueueJob == /\ audit=rev /\ ~rejected /\ jobRev=0
            /\ jobRev'=rev /\ jobDep'=dep
            /\ UNCHANGED <<rev,dep,lane,audit,formal,formalDep,alignment,rejected,published>>
CompleteTrustedJob ==
    /\ jobRev#0
    /\ IF jobRev=rev /\ jobDep=dep /\ audit=rev /\ ~rejected
       THEN /\ formal'=rev /\ formalDep'=dep /\ alignment'=0 /\ published'=FALSE
       ELSE UNCHANGED <<formal,formalDep,alignment,published>>
    /\ jobRev'=0 /\ jobDep'=0
    /\ UNCHANGED <<rev,dep,lane,audit,rejected>>
FailJob == /\ jobRev#0 /\ jobRev'=0 /\ jobDep'=0
           /\ UNCHANGED <<rev,dep,lane,audit,formal,formalDep,alignment,rejected,published>>
Align(actor) == /\ actor#"author" /\ formal=rev /\ formalDep=dep /\ ~rejected
                /\ alignment'=rev
                /\ UNCHANGED <<rev,dep,lane,audit,formal,formalDep,rejected,published,jobRev,jobDep>>
Publish == /\ lane=rev /\ audit=rev /\ formal=rev /\ formalDep=dep /\ alignment=rev
           /\ ~rejected /\ published'=TRUE
           /\ UNCHANGED <<rev,dep,lane,audit,formal,formalDep,alignment,rejected,jobRev,jobDep>>
Revise == /\ rev<MaxRevision /\ rev'=rev+1 /\ rejected'=FALSE /\ published'=FALSE
          /\ UNCHANGED <<dep,lane,audit,formal,formalDep,alignment,jobRev,jobDep>>
DepChange == /\ dep<MaxRevision /\ dep'=dep+1
             /\ lane'=0 /\ audit'=0 /\ formal'=0 /\ alignment'=0 /\ published'=FALSE
             /\ UNCHANGED <<rev,formalDep,rejected,jobRev,jobDep>>
Reject == /\ audit'=0 /\ formal'=0 /\ alignment'=0 /\ rejected'=TRUE /\ published'=FALSE
          /\ UNCHANGED <<rev,dep,lane,formalDep,jobRev,jobDep>>
Next == \/ (\E a \in {"author","lane","auditor"}: Lane(a) \/ Audit(a) \/ Align(a))
        \/ QueueJob \/ CompleteTrustedJob \/ FailJob \/ Publish \/ Revise \/ DepChange \/ Reject
Spec == Init /\ [][Next]_vars
Safety == published => /\ lane=rev /\ audit=rev /\ formal=rev /\ formalDep=dep /\ alignment=rev /\ ~rejected
NoUnverifiedCertification == alignment=rev => (formal=rev /\ formalDep=dep /\ audit=rev /\ ~rejected)
NoRejectedPublication == rejected => ~published
QueueConsistent == (jobRev=0) = (jobDep=0)
====
