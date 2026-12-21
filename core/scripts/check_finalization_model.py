"""Finite-state exhaustive check corresponding to Finalization.tla, not TLC."""
from collections import deque
def check(cap=3):
    initial=(1,0,0,0,0,1,0,False,False)
    seen={initial}; queue=deque([initial]); transitions=0
    while queue:
        v,l,a,f,s,d,vd,rejected,p=queue.popleft()
        assert not p or (v==l==a==f==s and d==vd and not rejected)
        assert s!=v or (f==v and vd==d and a==v and not rejected)
        assert not rejected or not p
        out=[]
        for actor in ("author","lane","auditor"):
            if not rejected and actor=="lane": out.append((v,v,a,f,s,d,vd,rejected,p))
            if not rejected and actor=="auditor" and l==v: out.append((v,l,v,f,s,d,vd,rejected,p))
            if not rejected and actor!="author" and f==v and vd==d: out.append((v,l,a,f,v,d,vd,rejected,p))
        if not rejected and a==v: out.append((v,l,a,v,0,d,d,rejected,False))
        if not rejected and v==l==a==f==s and d==vd: out.append((v,l,a,f,s,d,vd,rejected,True))
        if v<cap: out.append((v+1,l,a,f,s,d,vd,False,False))
        if d<cap: out.append((v,0,0,0,0,d+1,vd,rejected,False))
        out.append((v,l,0,0,0,d,vd,True,False))
        for n in out:
            transitions+=1
            if n not in seen: seen.add(n);queue.append(n)
    return len(seen),transitions
if __name__=="__main__":
    print("PASS finite-state safety exploration:",check())
