"""Build the paper figure using aggregate certificates only."""
import csv
from fractions import Fraction as F
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np
plt.rcParams.update({'font.size':8,'axes.spines.top':False,'axes.spines.right':False,
                     'axes.spines.left':False,'axes.spines.bottom':False,'pdf.fonttype':42})
fig,(ax,bx)=plt.subplots(1,2,figsize=(7.08,2.68),gridspec_kw={'width_ratios':[1,1.08]})
def label(r):
    period='24' if r['period']=='early' else '26'
    if r['panel']=='annual':return str(int(period)-1)+'–'+period+'   '+r['a']
    return '20'+period+'   '+r['a']+'/'+r['b']
for a,path,v1,v2,c,l1,l2 in [(ax,'frontier','mixture_pct','frontier_pct','#007364','Mixture','Optimal'),
                            (bx,'certificate','uniform','half_bound','#ac492c','Uniform','Lower bound')]:
    rows=list(csv.DictReader(open('reporting/'+path+'.csv')))
    y=np.arange(len(rows))[::-1]
    x,z=[[float(F(r[v])) for r in rows] for v in (v1,v2)]
    a.set_yticks(y,[label(r) for r in rows],fontsize=7.1)
    a.set_axisbelow(True)
    a.grid(axis='x',color='#e2e3e6')
    a.tick_params(length=0)
    a.hlines(y,x,z,lw=1.4,color=c)
    a.scatter(x,y,marker='o',facecolor='white',edgecolor='#283748',s=16,label=l1,zorder=3)
    a.scatter(z,y,marker='s',color=c,s=14,label=l2,zorder=3)
    a.legend(ncol=2,bbox_to_anchor=(.5,1),loc='lower center',frameon=False,handlelength=.9,columnspacing=1.1,borderaxespad=0)
    a.margins(y=.055,x=.06)
ax.set_xlabel('A    Expected width removed (%)',fontweight='bold')
bx.set_xlabel('B    Mean checks to first exception',fontweight='bold')
fig.subplots_adjust(bottom=.17,top=.88,left=.11,right=.98,wspace=.42)
fig.savefig('journal/fig/audit-policy.pdf',metadata={'CreationDate':None})
