---- MODULE TeamAudit ----
EXTENDS Naturals, FiniteSets, TLC
CONSTANT Workers, NeonWorker
Families == [w \in Workers |-> IF w=NeonWorker THEN "neon" ELSE "gpt"]
Modes == {"DISCOVERY", "ADVERSARIAL_AUDIT"}
Classes == {"THEOREM_COUNTEREXAMPLE","PROOF_INVALID","PROOF_GAP","PROOF_REPAIRED","PROOF_VERIFIED","INCONCLUSIVE","NO_FLAW_FOUND"}
Negative == {"THEOREM_COUNTEREXAMPLE","PROOF_INVALID","PROOF_GAP"}
Noncert == {"INCONCLUSIVE","NO_FLAW_FOUND"}
VARIABLES phase, proposals, ballots, selected, endings, closed, kind, stage, author, reviewer, auditor, formOK, sourceOK, copy, approved, original
vars == <<phase, proposals, ballots, selected, endings, closed, kind, stage, author, reviewer, auditor, formOK, sourceOK, copy, approved, original>>
Majority(v, choice) == Cardinality({w \in Workers: v[w]=choice}) * 2 > Cardinality(Workers)
Mixed(v,choice) == {Families[w]: w \in {x \in Workers: v[x]=choice}} = {Families[w]: w \in Workers}
Init == /\ phase="PROPOSING" /\ proposals={} /\ ballots=[w \in Workers |-> "NONE"]
        /\ selected="NONE" /\ endings=[w \in Workers |-> "NONE"] /\ closed=FALSE
        /\ kind="NONE" /\ stage="NONE" /\ author="NONE" /\ reviewer="NONE" /\ auditor="NONE"
        /\ formOK=FALSE /\ sourceOK=FALSE /\ copy=FALSE /\ approved=FALSE /\ original="UNCHANGED"
Propose(m) ==
    /\ phase="PROPOSING" /\ m \notin proposals /\ proposals'=proposals \cup {m}
    /\ phase'=IF proposals'=Modes THEN "VOTING" ELSE phase
    /\ UNCHANGED <<ballots,selected,endings,closed,kind,stage,author,reviewer,auditor,formOK,sourceOK,copy,approved,original>>
Vote(w,m) ==
    /\ phase="VOTING" /\ ballots[w]="NONE" /\ m \in Modes \cup {"ABSTAIN"}
    /\ ballots'=[ballots EXCEPT ![w]=m]
    /\ IF Majority(ballots',m) /\ Mixed(ballots',m) /\ m \in Modes THEN /\ phase'="SELECTED" /\ selected'=m
       ELSE /\ phase'=phase /\ selected'=selected
    /\ UNCHANGED <<proposals,endings,closed,kind,stage,author,reviewer,auditor,formOK,sourceOK,copy,approved,original>>
Expire == /\ phase \in {"PROPOSING","VOTING"} /\ phase'="EXPIRED"
          /\ UNCHANGED <<proposals,ballots,selected,endings,closed,kind,stage,author,reviewer,auditor,formOK,sourceOK,copy,approved,original>>
EndVote(w,c) ==
    /\ phase="SELECTED" /\ ~closed /\ endings[w]="NONE" /\ c \in {"CONTINUE","ARCHIVE","ABSTAIN"}
    /\ endings'=[endings EXCEPT ![w]=c]
    /\ closed'=(Majority(endings',"ARCHIVE") /\ Mixed(endings',"ARCHIVE"))
    /\ UNCHANGED <<phase,proposals,ballots,selected,kind,stage,author,reviewer,auditor,formOK,sourceOK,copy,approved,original>>
Submit(w,k) ==
    /\ selected="ADVERSARIAL_AUDIT" /\ stage="NONE" /\ k \in Classes
    /\ kind'=k /\ stage'="CANDIDATE" /\ author'=w
    /\ UNCHANGED <<phase,proposals,ballots,selected,endings,closed,reviewer,auditor,formOK,sourceOK,copy,approved,original>>
Lane(w) ==
    /\ stage="CANDIDATE" /\ w#author /\ reviewer'=w
    /\ stage'=IF kind \in Noncert THEN "OBSERVATION" ELSE "LANE"
    /\ UNCHANGED <<phase,proposals,ballots,selected,endings,closed,kind,author,auditor,formOK,sourceOK,copy,approved,original>>
Audit(w) ==
    /\ stage="LANE" /\ w#author /\ w#reviewer /\ Cardinality({Families[author],Families[reviewer],Families[w]})>=2 /\ auditor'=w /\ stage'="AUDIT"
    /\ UNCHANGED <<phase,proposals,ballots,selected,endings,closed,kind,author,reviewer,formOK,sourceOK,copy,approved,original>>
Verify ==
    /\ stage="AUDIT" /\ stage'="FORMAL" /\ formOK'=TRUE
    /\ UNCHANGED <<phase,proposals,ballots,selected,endings,closed,kind,author,reviewer,auditor,sourceOK,copy,approved,original>>
Align(w) ==
    /\ stage="FORMAL" /\ w#author /\ formOK /\ kind \notin Noncert
    /\ stage'="SUPPORTED" /\ sourceOK'=TRUE
    /\ copy'=(kind \in Negative)
    /\ UNCHANGED <<phase,proposals,ballots,selected,endings,closed,kind,author,reviewer,auditor,formOK,approved,original>>
ExternalApprove ==
    /\ copy /\ stage="SUPPORTED" /\ ~approved /\ approved'=TRUE
    /\ UNCHANGED <<phase,proposals,ballots,selected,endings,closed,kind,stage,author,reviewer,auditor,formOK,sourceOK,copy,original>>
Next == (\E m \in Modes: Propose(m)) \/ (\E w \in Workers,m \in Modes \cup {"ABSTAIN"}: Vote(w,m))
        \/ Expire \/ (\E w \in Workers,c \in {"CONTINUE","ARCHIVE","ABSTAIN"}: EndVote(w,c))
        \/ (\E w \in Workers,k \in Classes: Submit(w,k)) \/ (\E w \in Workers: Lane(w) \/ Audit(w) \/ Align(w))
        \/ Verify \/ ExternalApprove
Spec == Init /\ [][Next]_vars
ElectionMajority == selected# "NONE" => Majority(ballots,selected) /\ Mixed(ballots,selected)
ClosureMajority == closed => Majority(endings,"ARCHIVE") /\ Mixed(endings,"ARCHIVE")
Independent == stage \in {"AUDIT","FORMAL","SUPPORTED"} => author#reviewer /\ author#auditor /\ reviewer#auditor /\ Cardinality({Families[author],Families[reviewer],Families[auditor]})>=2
SupportedGate == stage="SUPPORTED" => formOK /\ sourceOK /\ kind \notin Noncert
CopyOnly == original="UNCHANGED" /\ (copy => kind \in Negative /\ stage="SUPPORTED")
ApprovalGate == approved => copy /\ stage="SUPPORTED"
====