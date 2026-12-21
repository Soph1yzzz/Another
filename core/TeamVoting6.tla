---- MODULE TeamVoting6 ----
EXTENDS Naturals, FiniteSets, TLC
CONSTANT Workers, NeonWorkers
Family(w) == IF w \in NeonWorkers THEN "neon" ELSE "gpt"
Choices == {"A","B","ABSTAIN"}
VARIABLES phase, roster, active, votes, result, runoff
vars == <<phase,roster,active,votes,result,runoff>>
Empty == [w \in Workers |-> "NONE"]
Count(c) == Cardinality({w \in roster : votes[w]=c})
Mixed(c) == {Family(w): w \in {x \in roster: votes[x]=c}} = {"gpt","neon"}
Win(c) == c \in {"A","B"} /\ Count(c)*2 > Cardinality(roster) /\ ((phase="CLOSURE" /\ c="B") \/ Mixed(c))
Init == /\ phase="TOPIC" /\ roster=Workers /\ active=Workers
        /\ votes=Empty /\ result="NONE" /\ runoff=FALSE
Vote(w,c) == /\ phase \in {"TOPIC","CLOSURE"} /\ w \in roster /\ votes[w]="NONE" /\ c \in Choices
             /\ votes'=[votes EXCEPT ![w]=c] /\ UNCHANGED <<phase,roster,active,result,runoff>>
Resolve == /\ phase \in {"TOPIC","CLOSURE"} /\ \E c \in {"A","B"}: Win(c)
           /\ result'= CHOOSE c \in {"A","B"}: Win(c)
           /\ phase'=IF phase="TOPIC" THEN "SELECTED" ELSE IF result'="A" THEN "CLOSED" ELSE "CONTINUE"
           /\ UNCHANGED <<roster,active,votes,runoff>>
Expire == /\ phase \in {"TOPIC","CLOSURE"} /\ ~\E c \in {"A","B"}: Win(c)
          /\ active'=active \ {w \in roster: votes[w]="NONE"}
          /\ phase'=IF phase="TOPIC" THEN "EXPIRED" ELSE "CONTINUE"
          /\ UNCHANGED <<roster,votes,result,runoff>>
Runoff == /\ phase="EXPIRED" /\ ~runoff /\ active=roster /\ Count("A")>0 /\ Count("B")>0
          /\ phase'="TOPIC" /\ runoff'=TRUE /\ votes'=Empty
          /\ UNCHANGED <<roster,active,result>>
OpenClosure == /\ phase="SELECTED" /\ Cardinality(active)>=2 /\ {Family(w):w \in active}={"gpt","neon"}
               /\ phase'="CLOSURE" /\ roster'=active /\ votes'=Empty /\ result'="NONE"
               /\ UNCHANGED <<active,runoff>>
Rejoin(w) == /\ phase \in {"EXPIRED","CONTINUE"} /\ w \notin active
             /\ active'=active \cup {w} /\ UNCHANGED <<phase,roster,votes,result,runoff>>
End == /\ phase \in {"EXPIRED","CONTINUE","CLOSED"} /\ UNCHANGED vars
Next == (\E w \in Workers,c \in Choices: Vote(w,c)) \/ Resolve \/ Expire \/ Runoff \/ OpenClosure \/ (\E w \in Workers:Rejoin(w)) \/ End
Spec == Init /\ [][Next]_vars
TypeOK == /\ roster \subseteq Workers /\ active \subseteq Workers /\ votes \in [Workers -> Choices \cup {"NONE"}]
SafeDecision == phase \in {"SELECTED","CLOSED"} => (Count(result)*2 > Cardinality(roster) /\ Mixed(result))
NoSilenceClosure == phase="CONTINUE" => (result="NONE" \/ (result="B" /\ Count("B")*2>Cardinality(roster)))
FrozenRoster == \A w \in Workers\roster: votes[w]="NONE"
====
