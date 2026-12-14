"""Generate the interval figure directly from the verified results."""
from pathlib import Path
from csv import DictReader
import matplotlib as mpl
mpl.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
mpl.rcParams.update({'font.size':8,'pdf.fonttype':42,'font.family':'DejaVu Sans'})
data={}
for rec in DictReader(Path('joint/results.csv').open()):
    if rec['panel']=='linux' and rec['variant']=='effective' and rec['a']=='E1' and rec['b']=='E4':
        data['Linux '+rec['scope']]=rec
    if rec['panel']=='strict' and rec['scope']=='all' and rec['variant']=='original':
        data['WPT '+rec['a']+'/'+rec['b']]=rec
assert len(data)==5
fig,ax=plt.subplots(figsize=(3.42,2.35))
fig.subplots_adjust(left=.278,bottom=.24,right=.972,top=.825)
ax.axvline(0,color='#37434c',lw=.8,ls=':',zorder=0)
for j,r in enumerate(data.values()):
    b,c,r=[100*int(r[k])/int(r['n']) for k in ['margin','row_radius','radius']]
    ax.plot([b-c,b+c],[j]*2,color='#9eaab3',lw=1.2,marker='|',ms=5)
    ax.plot([b-r,b+r],[j]*2,color='#136572',lw=4,solid_capstyle='butt')
    ax.plot(b,j,'o',color='#181e23',ms=4,mec='white',mew=.6)
ax.set_yticks(range(5),['Linux start','Endpoints','WPT 1/2','WPT 1/3','WPT 2/3'])
ax.set_xlim(-12,20);ax.set_xticks(range(-10,21,5));ax.set_ylim(4.5,-.5)
ax.tick_params(length=0,pad=2)
ax.spines[:].set_visible(False)
ax.set_xlabel('Signed difference per 100 cases',labelpad=4)
fig.legend(handles=[Line2D([0],[0],color='#9eaab3',lw=1.3,label='Context only'),Line2D([0],[0],color='#136572',lw=4,label='Both'),Line2D([0],[0],marker='o',ms=4,color='#181e23',ls='none',label='Reference')],loc='upper center',ncol=3,frameon=False,fontsize=7.5,columnspacing=1,handlelength=1.4)
fig.savefig('journal/fig/joint-ranges.pdf',metadata={'CreationDate':None})
