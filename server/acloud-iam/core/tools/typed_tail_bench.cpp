// Local same-host HTTP benchmark; compile with g++ -O3 -std=c++17 -pthread and -lcurl.
#include <curl/curl.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <string>
#include <thread>
#include <vector>
using namespace std;
using Clock=chrono::steady_clock;
struct Job {string body; int kind, lane;};
struct Sample {double us; int kind, lane; bool ok; long code; int cand,eval;};
static size_t writebody(char *p,size_t size,size_t n,void *dst) { auto len=size*n; static_cast<string*>(dst)->append(p,len); return len; }
static int field(const string& body,const string& key) {
    auto p=body.find("\""+key+"\":");
    if(p==string::npos) return -1;
    return atoi(body.c_str()+p+key.size()+3);
}
static const char* verdicts[]{"allow", "explicit_deny", "implicit_deny"};
static const char* lanes[]{"exact","shared","late-last","middle-gap","hard","numeric","date","ip","text","unselective"};
static vector<Job> jobs(const string& s,int n,int offset,int cardinality) {
    vector<Job> out; out.reserve(n);
    for(int j=0;j<n;++j) {
        const long k=offset+j;
        int lane=0;
        for(int i=0;i<10;i++) if(s==lanes[i]) lane=i;
        if(s=="mixed") lane=k%500==0?2:(k%10==1?1:0);
        int idx=(k*104729L+37)%cardinality;
        bool hit=k%4!=0; if(!hit) idx+=cardinality;
        int kind=!hit?2:idx%7==0?1:0;
        char group[50];
        snprintf(group,sizeof group,"join/grp-%08d-owner-prod",idx);
        string tag=group;
        const char *scope=lanes[lane];
        if(lane>=2) {
            kind=1;
            if(lane<=4 || lane==9) {
                tag="join/grp-";
                for(int n=0;n<8;++n) tag+="0123456789";
                if(lane==2) tag+="-owner----prodzz";
                else if(lane==3) tag+="-segment----end-owner-prodzz";
                else tag+="-owner-prodzz";
            }
        }
        const char *extra=lane==9 ? R"(,"aws:principaltag/skip":"late","aws:principaltag/keep":"other")" : "";
        char b[1200];
        snprintf(b,sizeof b,R"({"revision_floor":313,"action":"docs:GetReportExport","caller":{"kind":"user","id":"arn:aws:iam::111111111111:user/alice","account":"111111111111","identity_scopes":["%s"],"attributes":{"tag":"%s","mode":"late","score":"0.125","when":"2026-01-01T00:00:00Z","ip":"198.51.100.9","label":"target-label","probe":"%09ld"%s}},"checks":[{"action":"docs:GetReportExport","resource":"arn:jaco:docs:::bucket/tenant-%08d/projects/us-east/prod/finance/report.csv","resource_type":"object","resource_account":"111111111111"}]})",scope,tag.c_str(),k,extra,idx);
        out.push_back({b,kind,lane});
    }
    return out;
}
struct Connection {
    CURL *h;
    Connection(const string& url,curl_slist *headers):h(curl_easy_init()) {
        if(!h) abort();
        curl_easy_setopt(h,CURLOPT_URL,url.c_str()); curl_easy_setopt(h,CURLOPT_HTTPHEADER,headers);
        curl_easy_setopt(h,CURLOPT_NOPROXY,"*"); curl_easy_setopt(h,CURLOPT_NOSIGNAL,1L);
        curl_easy_setopt(h,CURLOPT_TIMEOUT,45L); curl_easy_setopt(h,CURLOPT_TCP_NODELAY,1L);
        curl_easy_setopt(h,CURLOPT_WRITEFUNCTION,writebody);
    }
    ~Connection(){curl_easy_cleanup(h);}
    Sample request(const Job& x) {
        string body; long code=0;
        curl_easy_setopt(h,CURLOPT_WRITEDATA,&body); curl_easy_setopt(h,CURLOPT_POSTFIELDS,x.body.c_str());
        curl_easy_setopt(h,CURLOPT_POSTFIELDSIZE,long(x.body.size()));
        auto tic=Clock::now(); CURLcode rc=curl_easy_perform(h);
        double us=chrono::duration<double,micro>(Clock::now()-tic).count();
        curl_easy_getinfo(h,CURLINFO_RESPONSE_CODE,&code);
        int cand=field(body,"candidates"), eval=field(body,"evaluated");
        bool ok=rc==CURLE_OK&&code==200&&cand>=0&&eval>=0&&body.find(string("\"decision\":\"")+verdicts[x.kind]+"\"")!=string::npos;
        if(!ok) fprintf(stderr,"want=%s code=%ld rc=%d body=%s\n",verdicts[x.kind],code,int(rc),body.c_str());
        return {us,x.kind,x.lane,ok,code,cand,eval};
    }
};
static double run(const string& url,curl_slist *headers,int c,const vector<Job>& warm,const vector<Job>& input,vector<Sample>& output) {
    output.resize(input.size()); atomic<int> ready{0}, done{0}; atomic<bool> go{false}, bad{false};
    vector<thread> pool;
    for(int k=0;k<c;++k) pool.emplace_back([&,k] {
        Connection conn(url,headers);
        for(size_t i=k;i<warm.size();i+=c) if(!conn.request(warm[i]).ok) bad=true;
        ++ready; while(!go.load()) this_thread::yield();
        for(size_t i=k;i<input.size();i+=c) output[i]=conn.request(input[i]);
        ++done;
    });
    while(ready.load()!=c) this_thread::sleep_for(chrono::microseconds(100));
    auto start=Clock::now();go=true;
    while(done.load()!=c) this_thread::sleep_for(chrono::microseconds(100));
    double seconds=chrono::duration<double>(Clock::now()-start).count();
    for(auto& t:pool) t.join(); if(bad) exit(1);
    return seconds;
}
int main(int argc,char **argv) {
    if(argc!=9 || !getenv("IAM_CHECK_TOKEN")) {
        cerr<<"usage: benchmark PORT SCOPE CARDINALITY CONNECTIONS REQUESTS WARMUP OFFSET ARM\n"; return 2;
    }
    string url=string("http://127.0.0.1:")+argv[1]+"/v1/iam/check";
    string scenario=argv[2], arm=argv[8];
    int cardinality=atoi(argv[3]),c=atoi(argv[4]),n=atoi(argv[5]),warm=atoi(argv[6]),offset=atoi(argv[7]);
    if(cardinality<=0 || c<=0 || n<=0 || warm<c) return 2;
    curl_global_init(CURL_GLOBAL_DEFAULT);
    auto headers=curl_slist_append(nullptr,(string("Authorization: Bearer ")+getenv("IAM_CHECK_TOKEN")).c_str());
    headers=curl_slist_append(headers,"Content-Type: application/json");
    vector<Sample> out;
    auto seconds=run(url,headers,c,jobs(scenario,warm,5500000,cardinality),jobs(scenario,n,offset,cardinality),out);
    int errors=0,busy=0;for(auto& x:out){errors+=!x.ok;busy+=x.code==503;}
    printf("{\"arm\":\"%s\",\"scenario\":\"%s\",\"policies\":%d,\"connections\":%d,\"requests\":%d,\"seconds\":%.7f,\"req_s\":%.2f,\"errors\":%d,\"http_503\":%d,\"decisions\":{",arm.c_str(),scenario.c_str(),cardinality,c,n,seconds,n/seconds,errors,busy);
    auto stats=[&](int filter, bool lanesMode) {
        vector<double> v; long cand=0,eval=0;int mx=0;
        for(auto& x:out) if(x.ok && (filter<0 || (lanesMode?x.lane:x.kind)==filter)) {
            v.push_back(x.us);cand+=x.cand;eval+=x.eval;mx=max(mx,x.eval);
        }
        sort(v.begin(),v.end());
        if(v.empty()) {printf("null");return;}
        auto p=[&](int q){return v[(v.size()*q+999)/1000-1];};
        printf("{\"n\":%zu,\"mean_candidates\":%.2f,\"mean_evaluated\":%.2f,\"max_evaluated\":%d,\"p50_us\":%.2f,\"p99_us\":%.2f,\"p999_us\":%.2f,\"max_us\":%.2f}",v.size(),double(cand)/v.size(),double(eval)/v.size(),mx,p(500),p(990),p(999),v.back());
    };
    for(int kind:{0,1,2}) {
        printf("%s\"%s\":",kind?",":"",verdicts[kind]); stats(kind,false);
    }
    printf("},\"lanes\":{");
    for(int lane=0;lane<10;++lane) {
        printf("%s\"%s\":",lane?",":"",lanes[lane]); stats(lane,true);
    }
    printf("},\"overall\":");stats(-1,false);puts("}");
    curl_slist_free_all(headers);curl_global_cleanup();return errors?1:0;
}
