---- MODULE Enrollment ----
EXTENDS Naturals, FiniteSets, TLC
CONSTANTS Invites, Actors, Transports, None, InviteFamily, ActorFamily, i1, i2, g1, g2
IFam == [i \in Invites |-> IF i \in {i1,i2} THEN "gpt" ELSE "neon"]
AFam == [a \in Actors |-> IF a \in {g1,g2} THEN "gpt" ELSE "neon"]
VARIABLES redeemed, connections, expired
vars == <<redeemed, connections, expired>>
Init == /\ redeemed = [i \in Invites |-> None]
        /\ connections = {} /\ expired = {}
Eligible(a) == \E i \in Invites : redeemed[i] = a
Enroll(i,a) == /\ redeemed[i] = None /\ i \notin expired
               /\ ~Eligible(a)
               /\ InviteFamily[i] = ActorFamily[a]
               /\ redeemed' = [redeemed EXCEPT ![i] = a]
               /\ UNCHANGED <<connections,expired>>
Connect(a,t) == /\ Eligible(a)
                /\ connections' = connections \cup {<<a,t>>}
                /\ UNCHANGED <<redeemed,expired>>
Expire(i) == /\ redeemed[i]=None /\ i \notin expired /\ expired'=expired \cup {i} /\ UNCHANGED <<redeemed,connections>>
Next == (\E i \in Invites, a \in Actors : Enroll(i,a))
        \/ (\E a \in Actors, t \in Transports : Connect(a,t)) \/ (\E i \in Invites: Expire(i))
Spec == Init /\ [][Next]_vars
TypeOK == /\ redeemed \in [Invites -> Actors \cup {None}]
          /\ connections \subseteq Actors \X Transports
OneInvitePerActor == \A i,j \in Invites : (redeemed[i] # None /\ redeemed[i] = redeemed[j]) => i = j
FamilyBound == \A i \in Invites : redeemed[i] # None => InviteFamily[i] = ActorFamily[redeemed[i]]
OnlyEnrolledConnect == \A p \in connections : Eligible(p[1])
ExpiredUnused == \A i \in expired: redeemed[i]=None
====
