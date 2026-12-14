"""Solve a deliberately favorable first-discovery problem over all permutations."""
from pathlib import Path
import runpy
from itertools import permutations,product
import numpy as np
from scipy.optimize import linprog
from fractions import Fraction as F
if not __debug__:raise SystemExit('assertions required')
limit=runpy.run_path('reporting/certificate.py')['limit']
cases=loose=0
for w in ([2,1],[2,2,1],[4,3,3,1],[3,3,2,1,1],[6,5,4,3,2,1],[4,4,4,4]):
    m=len(w)
    orders=list(permutations(range(m)))
    a=np.zeros((m+1,m,len(orders)))
    for j,s in enumerate(orders):
        for k,i in enumerate(s):a[k+1:,i,j]=1
    for rho in (F(0),F(1,2),F(1)):
        con=dict(A_eq=[np.ones(len(orders))],b_eq=[1],A_ub=-a.reshape(-1,len(orders)),b_ub=-np.repeat(np.arange(m+1)*float(rho)/m,m))
        # Optimize each prefix separately, without using the envelope.
        utility=np.array(w)@a
        best=[]
        for k in range(1,m):
            x=linprog(-utility[k],**con)
            assert x.success
            best.append(-x.fun)
        con.update(A_eq=[*con['A_eq'],*utility[1:m]],b_eq=[1,*best])
        for hit in product([False,True],repeat=m):
            if not any(hit):continue
            time=[next(k for k,i in enumerate(s,1) if hit[i]) for s in orders]
            expected=linprog(time,**con)
            assert expected.success
            top=max(x for x,q in zip(w,hit) if q)
            p=1+sum(x>top for x in w)
            b=limit(m,p,sum(hit),rho)
            assert expected.fun>=float(b)-1e-7
            cases+=1
            loose+=int(expected.fun>float(b)+1e-7)
print(cases,'small oracle LP checks of discovery bound;',loose,'strict gaps at tolerance 1e-7')
