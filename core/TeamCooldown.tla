---- MODULE TeamCooldown ----
EXTENDS Naturals, FiniteSets, TLC
CONSTANT Workers, NeonWorkers, Proposers
Family(w) == IF w \in NeonWorkers THEN "neon" ELSE "gpt"
Mixed(S) == {Family(w):w \in S}={"gpt","neon"}
VARIABLES phase, active, cooling, roster, responded, saved
vars == <<phase,active,cooling,roster,responded,saved>>
Init == /\ phase="PROPOSING" /\ active=Workers /\ cooling={}
        /\ roster=Workers /\ responded={} /\ saved=FALSE
Respond(w) == /\ phase \in {"PROPOSING","VOTING","CLOSURE"}
              /\ w \in (IF phase="PROPOSING" THEN Proposers ELSE roster)\responded
              /\ responded'=responded\cup{w}
              /\ UNCHANGED <<phase,active,cooling,roster,saved>>
StartVote == /\ phase="PROPOSING" /\ Proposers \subseteq responded
             /\ phase'="VOTING" /\ responded'={}
             /\ UNCHANGED <<active,cooling,roster,saved>>
Select == /\ phase="VOTING" /\ Cardinality(responded)*2>Cardinality(roster) /\ Mixed(responded)
          /\ phase'="SELECTED" /\ UNCHANGED <<active,cooling,roster,responded,saved>>
Timeout == /\ phase \in {"PROPOSING","VOTING","CLOSURE"}
           /\ LET missing == (IF phase="PROPOSING" THEN Proposers ELSE roster)\responded
              IN /\ active'=active\missing /\ cooling'=cooling\cup missing
           /\ phase'=IF phase="CLOSURE" THEN "SELECTED" ELSE "EXPIRED"
           /\ UNCHANGED <<roster,responded,saved>>
Poll(w) == /\ w \notin cooling /\ active'=active\cup{w}
           /\ UNCHANGED <<phase,cooling,roster,responded,saved>>
CooldownElapsed(w) == /\ w \in cooling /\ cooling'=cooling\{w}
                     /\ UNCHANGED <<phase,active,roster,responded,saved>>
Drop(w) == /\ phase="SELECTED" /\ w \in active /\ active'=active\{w}
           /\ UNCHANGED <<phase,cooling,roster,responded,saved>>
Save == /\ phase="SELECTED" /\ ~saved /\ saved'=TRUE
        /\ UNCHANGED <<phase,active,cooling,roster,responded>>
OpenClosure == /\ phase="SELECTED" /\ saved /\ Mixed(active)
               /\ phase'="CLOSURE" /\ roster'=active /\ responded'={}
               /\ UNCHANGED <<active,cooling,saved>>
End == /\ phase \in {"EXPIRED","SELECTED"} /\ UNCHANGED vars
Next == (\E w \in Workers:Respond(w) \/ Poll(w) \/ CooldownElapsed(w) \/ Drop(w))
        \/ StartVote \/ Select \/ Timeout \/ Save \/ OpenClosure \/ End
Spec == Init /\ [][Next]_vars
TypeOK == /\ active \subseteq Workers /\ cooling \subseteq Workers
          /\ roster \subseteq Workers /\ responded \subseteq roster
CooldownExcluded == active \cap cooling={}
ClosureMixed == phase="CLOSURE" => Mixed(roster) /\ saved
SaveNeverNeedsQuorum == (phase="SELECTED" /\ ~saved) => ENABLED Save
====
