---- MODULE Finalization ----
EXTENDS Naturals
CONSTANT MaxRevision
VARIABLES revision, lane, audit, formal, semantic, dep, verifiedDep, rejected, published
vars == <<revision, lane, audit, formal, semantic, dep, verifiedDep, rejected, published>>
Init == /\ revision = 1 /\ dep = 1 /\ lane = 0 /\ audit = 0
        /\ formal = 0 /\ semantic = 0 /\ verifiedDep = 0
        /\ rejected = FALSE /\ published = FALSE
Lane(actor) == /\ actor = "lane" /\ ~rejected
               /\ lane' = revision
               /\ UNCHANGED <<revision, audit, formal, semantic, dep, verifiedDep, rejected, published>>
Audit(actor) == /\ actor = "auditor" /\ ~rejected
                /\ lane = revision /\ audit' = revision
                /\ UNCHANGED <<revision,lane,formal,semantic,dep,verifiedDep,rejected,published>>
Verify == /\ audit = revision /\ ~rejected /\ formal' = revision /\ verifiedDep' = dep
          /\ semantic' = 0 /\ published' = FALSE
          /\ UNCHANGED <<revision,lane,audit,dep,rejected>>
Align(actor) == /\ actor # "author" /\ ~rejected /\ formal = revision /\ verifiedDep = dep
                /\ semantic' = revision
                /\ UNCHANGED <<revision,lane,audit,formal,dep,verifiedDep,rejected,published>>
Publish == /\ lane = revision /\ audit = revision /\ formal = revision
           /\ semantic = revision /\ verifiedDep = dep /\ ~rejected /\ published' = TRUE
           /\ UNCHANGED <<revision,lane,audit,formal,semantic,dep,verifiedDep,rejected>>
Revise == /\ revision < MaxRevision /\ revision' = revision + 1
          /\ rejected' = FALSE /\ published' = FALSE
          /\ UNCHANGED <<lane,audit,formal,semantic,dep,verifiedDep>>
DependencyChange == /\ dep < MaxRevision /\ dep' = dep + 1
                    /\ lane' = 0 /\ audit' = 0 /\ formal' = 0 /\ semantic' = 0
                    /\ published' = FALSE
                    /\ UNCHANGED <<revision,verifiedDep,rejected>>
Reject == /\ audit' = 0 /\ formal' = 0 /\ semantic' = 0 /\ rejected' = TRUE /\ published' = FALSE
          /\ UNCHANGED <<revision,lane,dep,verifiedDep>>
Next == \/ (\E a \in {"author","lane","auditor"}: Lane(a) \/ Audit(a) \/ Align(a))
        \/ Verify \/ Publish \/ Revise \/ DependencyChange \/ Reject
Spec == Init /\ [][Next]_vars
Safety == published => /\ lane = revision /\ audit = revision /\ formal = revision
                        /\ semantic = revision /\ verifiedDep = dep /\ ~rejected
NoUnverifiedCertification == (semantic = revision) => (formal = revision /\ verifiedDep = dep /\ audit = revision /\ ~rejected)
NoRejectedPublication == rejected => ~published
====
