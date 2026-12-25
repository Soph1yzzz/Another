"""Small finite witnesses only. No compiler, remote work or certification."""
from itertools import combinations


def finite_hint(pool, kind, domain):
    if type(domain) is not tuple or not 1 <= len(domain) <= 18:
        raise ValueError("Invalid domain")
    def natural(n):
        return type(n) is int and 0 <= n < 2**31
    if kind == "progression" and all(map(natural,domain)):
        for a,b,c in combinations(sorted(set(domain)),3):
            if a+c == 2*b:
                return a,b,c
    elif kind == "transitivity" and all(type(e) is tuple and len(e)==2 and
                                        all(map(natural,e)) for e in domain):
        edges = set(domain)
        for a,b in sorted(edges):
            for y,c in sorted(edges):
                if b==y and (a,c) not in edges:
                    return a,b,c
    else:
        raise ValueError("Unknown task or invalid entries")
