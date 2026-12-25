// single linkage: same abstract id, or 4-gram Jaccard >= 0.5. stdin text: n, then per line: abs k g1..gk ; prints root per item
#include <bits/stdc++.h>
using namespace std; typedef unsigned long long u;
vector<int> P;int F(int x){while(P[x]!=x)x=P[x]=P[P[x]];return x;}
int main(){int n;scanf("%d",&n);vector<vector<u>>S(n);P.resize(n);unordered_map<int,int>A;unordered_map<u,int>df;
for(int i=0;i<n;i++){P[i]=i;int a,k;scanf("%d %d",&a,&k);S[i].resize(k);for(auto&x:S[i]){scanf("%llu",&x);df[x]++;}auto r=A.emplace(a,i);if(!r.second)P[F(i)]=F(r.first->second);}
vector<int>o(n);iota(o.begin(),o.end(),0);sort(o.begin(),o.end(),[&](int a,int b){return S[a].size()<S[b].size();});
unordered_map<u,vector<int>>I;vector<int>mark(n,-1);
vector<vector<u>>R=S;for(auto&v:S)sort(v.begin(),v.end());
for(auto&v:R)sort(v.begin(),v.end(),[&](u a,u b){int x=df[a],y=df[b];return x!=y?x<y:a<b;});
for(int i:o){size_t m=S[i].size();if(!m)continue;size_t p=m-(m+1)/2+1;
 for(size_t q=0;q<p;q++){auto it=I.find(R[i][q]);if(it==I.end())continue;for(int j:it->second){if(mark[j]==i)continue;mark[j]=i;size_t z=S[j].size();if(2*z<m||F(i)==F(j))continue;
  size_t c=0,a=0,b=0;while(a<m&&b<z){if(S[i][a]<S[j][b])a++;else if(S[i][a]>S[j][b])b++;else{c++;a++;b++;}}
  if(2*c>=m+z-c)P[F(i)]=F(j);}}
 for(size_t q=0;q<p;q++)I[R[i][q]].push_back(i);}
for(int i=0;i<n;i++)printf("%d\n",F(i));}
