// Canonical sparse binary assignment. Rebuild time-frontier connectivity on expiry.
// For each occupied byte one endpoint is a parity index. A second endpoint may be ground (K).
#include <algorithm>
#include <vector>
#include <cstdint>
#include <utility>
using namespace std;
struct Forest {
    int n;
    vector<int> parent,sz,head,tail,next;
    vector<uint64_t> freeSet;
    Forest(int k):n(k),parent(k+1),sz(k+1),head(k+1),tail(k+1),next(k+1),freeSet((k+63)/64){reset();}
    void reset(){
        for(int i=0;i<=n;i++){parent[i]=head[i]=tail[i]=i;sz[i]=1;next[i]=-1;}
        fill(freeSet.begin(),freeSet.end(),~uint64_t(0));
        if(n%64)freeSet.back()=(uint64_t(1)<<(n%64))-1;
    }
    int find(int i){
        while(parent[i]!=i){parent[i]=parent[parent[i]];i=parent[i];}
        return i;
    }
    bool add(int x,int y){
        x=find(x);y=find(y);if(x==y)return false;
        int z=find(n);
        if(x==z || y==z){
            int part=x==z?y:x;
            for(int i=head[part];i!=-1;i=next[i])freeSet[i>>6]&=~(uint64_t(1)<<(i&63));
        }
        if(sz[x]<sz[y])swap(x,y);
        parent[y]=x;sz[x]+=sz[y];next[tail[x]]=head[y];tail[x]=tail[y];
        return true;
    }
    int first(int from, const Forest* other=nullptr) const {
        for(int j=from;j<(int)freeSet.size();++j){
            uint64_t v=freeSet[j];if(other)v&=other->freeSet[j];
            if(v)return 64*j+__builtin_ctzll(v);
        }
        return n;
    }
};
struct Edge {int a,b,end;};
extern "C" int design(int K,int N,const int* table,int G,int* out){
    Forest border(K);vector<Forest> groups;
    for(int k=0;k<G;k++)groups.emplace_back(K);
    vector<Edge> open;
    int offset=0,expiry=N+2147480,prev=-2;
    for(int i=0;i<N;i++){
        int l=table[4*i],r=table[4*i+1],g=table[4*i+2],w=table[4*i+3];
        if(l<prev||l< -1||r<l||g>=G||g< -1||w<0)return -1;
        prev=l;
        if(l<0 && g<0)continue;
        if(l>expiry){
            border.reset();int count=0;expiry=2147483647;
            for(auto e:open)if(e.end>=l){
                open[count++]=e;
                if(!border.add(e.a,e.b))return -2;
                expiry=min(expiry,e.end);
            }
            open.resize(count);
        }
        Forest* A=l>=0?&border:&groups[g];
        Forest* B=(g>=0 && l>=0)?&groups[g]:nullptr;
        int both=0,one=0,two=0;
        for(int j=0;j<w;j++){
            int a=A->first(both,B),b=K;both=a>>6;
            if(a==K){
                if(!B)return -3;
                a=A->first(one);b=B->first(two);
                if(a==K||b==K||a==b)return -4;
                one=a>>6;two=b>>6;
            }
            if(!A->add(a,b) || (B&&!B->add(a,b)))return -5;
            if(l>=0){open.push_back({a,b,r});expiry=min(expiry,r);}
            out[2*offset]=a;out[2*offset+1]=b;offset++;
        }
    }
    return offset;
}
// First-fit unit-only baseline, with the same item order.
extern "C" int greedy(int K,int N,const int* table,int G){
    // A burst-only palette and a separate group palette always suffice.
    int W=(2*K+63)/64;
    vector<vector<uint64_t>> used(G+1,vector<uint64_t>(W));
    struct Slot{int end,bit;};
    vector<Slot> claims;
    int expiry=2147483647,maxused=0;
    for(int i=0;i<N;i++){
        int l=table[4*i],r=table[4*i+1],g=table[4*i+2],w=table[4*i+3];
        if(l<0 && g<0)continue;
        if(l>expiry){
            expiry=2147483647;int n=0;
            for(auto a:claims)if(a.end>=l){
                claims[n++]=a;expiry=min(expiry,a.end);
            }else used[G][a.bit>>6]&=~(uint64_t(1)<<(a.bit&63));
            claims.resize(n);
        }
        int j=0;
        while(w>0){
            if(j>=W)return -1;
            uint64_t avail=~((l>=0?used[G][j]:0)|(g>=0?used[g][j]:0));
            while(w>0 && avail){
                int k=__builtin_ctzll(avail),a=j*64+k;maxused=max(maxused,a+1);
                if(l>=0){used[G][j]|=uint64_t(1)<<k;claims.push_back({r,a});expiry=min(expiry,r);}
                if(g>=0)used[g][j]|=uint64_t(1)<<k;
                avail&=avail-1;--w;
            }
            ++j;
        }
    }
    return maxused;
}
