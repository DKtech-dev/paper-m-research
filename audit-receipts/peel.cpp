#include <vector>
#include <algorithm>
using namespace std;
// Distinct missing keys per scenario supplied by caller. Validate exact
// count peeling without using the algebra or the wire implementation.
extern "C" int check(int w,int M,const unsigned* H,const int* S){
    vector<int> cnt(3*w),id(3*w),q;
    int peak=0;
    for(int i=0;i<M;){
        int n=S[i++],left=n;
        q.clear();
        for(int j=0;j<n;j++){
            int k=S[i++];
            for(int r=0;r<3;r++){
                int a=r*w+H[3*k+r]%w;
                peak=max(peak,++cnt[a]);id[a]^=k;
                if(cnt[a]==1)q.push_back(a);
            }
        }
        while(!q.empty()){
            int a=q.back();q.pop_back();if(cnt[a]!=1)continue;
            int k=id[a];left--;
            for(int r=0;r<3;r++){
                int b=r*w+H[3*k+r]%w;
                id[b]^=k;
                if(--cnt[b]==1)q.push_back(b);
            }
        }
        if(left)return -1;
    }
    return peak;
}
