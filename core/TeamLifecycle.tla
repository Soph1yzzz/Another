---- MODULE TeamLifecycle ----
EXTENDS Naturals, FiniteSets, TLC
CONSTANT Workers, NeonWorkers
Family(w) == IF w \in NeonWorkers THEN "neon" ELSE "gpt"
Mixed(S) == {Family(w):w \in S}={"gpt","neon"}
VARIABLES phase,active,cooling,roster,proposers,responded,saved,archiveEver
vars == <<phase,active,cooling,roster,proposers,responded,saved,archiveEver>>
Pairs(S) == {P \in SUBSET S: Cardinality(P)=2}
Init == /\ phase="EXPIRED" /\ active=Workers /\ cooling={}
        /\ roster={} /\ proposers={} /\ responded={} /\ saved=FALSE /\ archiveEver=FALSE
Reopen == /\ phase="EXPIRED" /\ Mixed(active)
          /\ phase'="PROPOSING" /\ roster'=active /\ proposers' \in Pairs(active)
          /\ responded'={} /\ saved'=FALSE /\ UNCHANGED <<active,cooling,archiveEver>>
Respond(w) == /\ phase \in {"PROPOSING","VOTING","CLOSURE"}
              /\ w \in (IF phase="PROPOSING" THEN proposers ELSE roster)\responded
              /\ responded'=responded\cup{w}
              /\ UNCHANGED <<phase,active,cooling,roster,proposers,saved,archiveEver>>
StartVote == /\ phase="PROPOSING" /\ proposers \subseteq responded
             /\ phase'="VOTING" /\ responded'={} /\ proposers'={}
             /\ UNCHANGED <<active,cooling,roster,saved,archiveEver>>
Select == /\ phase="VOTING" /\ Cardinality(responded)*2>Cardinality(roster) /\ Mixed(responded)
          /\ phase'="SELECTED" /\ roster'={} /\ proposers'={} /\ responded'={}
          /\ UNCHANGED <<active,cooling,saved,archiveEver>>
Timeout == /\ phase \in {"PROPOSING","VOTING","CLOSURE"}
           /\ LET missing == (IF phase="PROPOSING" THEN proposers ELSE roster)\responded
              IN /\ active'=active\missing /\ cooling'=cooling\cup missing
           /\ phase'=IF phase="CLOSURE" THEN "SELECTED" ELSE "EXPIRED"
           /\ roster'={} /\ proposers'={} /\ responded'={}
           /\ UNCHANGED <<saved,archiveEver>>
Poll(w) == /\ w \notin cooling /\ active'=active\cup{w}
           /\ UNCHANGED <<phase,cooling,roster,proposers,responded,saved,archiveEver>>
CooldownElapsed(w) == /\ w \in cooling /\ cooling'=cooling\{w}
                     /\ UNCHANGED <<phase,active,roster,proposers,responded,saved,archiveEver>>
Drop(w) == /\ phase="SELECTED" /\ w \in active /\ active'=active\{w}
           /\ UNCHANGED <<phase,cooling,roster,proposers,responded,saved,archiveEver>>
Save == /\ phase="SELECTED" /\ ~saved /\ saved'=TRUE /\ archiveEver'=TRUE
        /\ UNCHANGED <<phase,active,cooling,roster,proposers,responded>>
OpenClosure == /\ phase="SELECTED" /\ saved /\ Mixed(active)
               /\ phase'="CLOSURE" /\ roster'=active /\ responded'={}
               /\ UNCHANGED <<active,cooling,proposers,saved,archiveEver>>
Continue == /\ phase="CLOSURE" /\ Cardinality(responded)*2>Cardinality(roster)
            /\ phase'="SELECTED" /\ roster'={} /\ proposers'={} /\ responded'={}
          /\ UNCHANGED <<active,cooling,saved,archiveEver>>
Close == /\ phase="CLOSURE" /\ Cardinality(responded)*2>Cardinality(roster) /\ Mixed(responded)
         /\ phase'="EXPIRED" /\ roster'={} /\ proposers'={} /\ responded'={}
         /\ UNCHANGED <<active,cooling,saved,archiveEver>>
Next == (\E w \in Workers:Respond(w) \/ Poll(w) \/ CooldownElapsed(w) \/ Drop(w))
        \/ Reopen \/ StartVote \/ Select \/ Timeout \/ Save \/ OpenClosure \/ Continue \/ Close
Spec == Init /\ [][Next]_vars /\ WF_vars(Reopen)
TypeOK == /\ active \subseteq Workers /\ cooling \subseteq Workers
          /\ roster \subseteq Workers /\ responded \subseteq roster /\ proposers \subseteq Workers
CooldownExcluded == active \cap cooling={}
FrozenProposers == phase="PROPOSING" => Cardinality(proposers)=2 /\ proposers \subseteq roster /\ Mixed(roster)
ClosureMixed == phase="CLOSURE" => Mixed(roster) /\ saved
SaveNeverNeedsQuorum == (phase="SELECTED" /\ ~saved) => ENABLED Save
ArchiveRetained == saved => archiveEver
ArchiveMonotonic == [][archiveEver => archiveEver']_vars
ReopenEnabled == (phase="EXPIRED" /\ Mixed(active)) => ENABLED Reopen
ReopenProgress == (phase="EXPIRED" /\ Mixed(active)) ~> (phase # "EXPIRED" \/ ~Mixed(active))
====
