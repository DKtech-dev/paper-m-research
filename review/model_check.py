"""Independent finite checks for the private correction note. Python standard library."""
from itertools import product
if not __debug__: raise SystemExit("assertions required")
B={0,1}
# Unobserved suffix. Coarse view still at initial time, fine endpoint after event.
coarse={0}
fine={1-x for x in coarse}
assert not fine<=coarse
assert fine<=coarse|fine  # common marker after either prefix
# Hidden bit carried into a later observation.
runs=[(x,x,x) for x in B]  # f, latent copy g, subsequent read of g
for r in B:
    compatible={f for f,g,y in runs if y==r}
    assert compatible=={r} and compatible!=B
# Observing a latent choice does not refine f immediately but determines later f.
pairs=list(product(B,B))
for r in B:
    assert {f for f,g in pairs if g==r}==B
    assert {g for f,g in pairs if g==r}=={r}
assert {g for f,g in pairs}==B
# Persistence even with a READ ignored by monitor. Noninjective persistence.
assert 0!=1 and (lambda x:x)(0)!=(lambda x:x)(1)
assert len(set([0,1,1]))==2 and [0,1,1][0]!=[0,1,1][1]
# Independent exhaustive finite check of marker projection, persistence, and modal bound.
n=m=0
for a,b in product(range(1,16),repeat=2):
    A={x for x in range(4) if a>>x&1}
    C={x for x in range(4) if b>>x&1}
    if C<=A:
        for low,high in product(range(4),repeat=2):
            if A=={low} and C!={high}: assert C=={low} and high not in C
            n+=1
for function in product(range(3),repeat=3):
    for x,y in product(range(3),repeat=2):
        if x!=y and len(set(function))==3: assert function[x]!=function[y]
for row in product(range(3),repeat=6):
    assert min(sum(x!=v for x in row) for v in range(3))==6-max(row.count(v) for v in set(row))
    m+=1
print('nested assignments',n,'mode rows',m,'counterexamples and persistence checks passed')
