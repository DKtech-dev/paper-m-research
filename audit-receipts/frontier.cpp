#include <algorithm>
#include <vector>
using namespace std;
// All intervals ending at request t with length B have one possible start.
// Each distinct key belongs if first >= start and last <= end.
extern "C" int diagnose(int N,int B,int n,int w,const unsigned* H,const int* pos,int* out){
    if(N<B||B<=0||w<0)return -1;
    int m=N-B+1;
    vector<vector<int>> jobs(m+8);
    for(int k=0;k<n;k++){
        int l=pos[3*k],r=pos[3*k+1],g=pos[3*k+2];
        for(int j=max(0,r-B+1);j<=min(l,N-B);++j)jobs[j].push_back(k);
        if(g>=0)jobs[m+g].push_back(k);
    }
    vector<int> c(3*w),id(3*w),q,seen;
    for(int i=0;i<m+8;i++){
        auto &job=jobs[i];
        int left=job.size(),peak=0;q.clear();seen.clear();
        if(w){
            for(int k:job)for(int h=0;h<3;h++){
                int a=h*w+H[3*k+h]%w;id[a]^=k;
                if(++c[a]==1){q.push_back(a);seen.push_back(a);}
                peak=max(peak,c[a]);
            }
            while(!q.empty()){
                int a=q.back();q.pop_back();if(c[a]!=1)continue;
                int k=id[a];left--;
                for(int h=0;h<3;h++){
                    int b=h*w+H[3*k+h]%w;
                    if(--c[b]==1)q.push_back(b);
                    id[b]^=k;
                }
            }
            for(int a:seen)c[a]=id[a]=0;
        }
        out[3*i]=job.size();out[3*i+1]=left;out[3*i+2]=peak;
    }
    return m+8;
}
