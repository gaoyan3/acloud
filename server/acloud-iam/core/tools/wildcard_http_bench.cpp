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
struct Job {string body; bool hit;};
struct Sample {double us; bool hit,ok; long code; int cand,eval;};
static size_t writebody(char *p,size_t size,size_t n,void *dst) { auto len=size*n; static_cast<string*>(dst)->append(p,len); return len; }
static int field(const string& body,const string& key) {
    auto p=body.find("\""+key+"\":");
    if(p==string::npos) return -1;
    return atoi(body.c_str()+p+key.size()+3);
}
static vector<Job> jobs(const string& s,int n,int offset) {
    vector<Job> out; out.reserve(n);
    for(int j=0;j<n;++j) {
        const long k=offset+j; bool hit=k%2; int idx=(k*104729L+37)%100000; if(!hit) idx+=100000;
        char b[1024];
        snprintf(b,sizeof b,R"({"revision_floor":311,"action":"docs:GetItem","caller":{"kind":"user","id":"arn:aws:iam::111111111111:user/alice","account":"111111111111","identity_scopes":["bench-%s"],"attributes":{"tag":"probe-team-%06d%s","probe":"%09ld"}},"checks":[{"action":"docs:GetItem","resource":"arn:jaco:docs:::bucket/team-%06d/docs/file.json","resource_type":"object","resource_account":"111111111111"}]})",s.c_str(),idx,s=="like_indexed"?"z":"-z",k,idx);
        out.push_back({b,hit});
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
        bool ok=rc==CURLE_OK&&code==200&&cand>=0&&eval>=0&&body.find(x.hit?"\"decision\":\"allow\"":"\"decision\":\"implicit_deny\"")!=string::npos;
        if(!ok) fprintf(stderr,"want=%s code=%ld rc=%d body=%s\n",x.hit?"allow":"implicit_deny",code,int(rc),body.c_str());
        return {us,x.hit,ok,code,cand,eval};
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
    if(argc!=2 || !getenv("IAM_CHECK_TOKEN")) return 2;
    string url=string("http://127.0.0.1:")+argv[1]+"/v1/iam/check";
    curl_global_init(CURL_GLOBAL_DEFAULT);
    auto headers=curl_slist_append(nullptr,(string("Authorization: Bearer ")+getenv("IAM_CHECK_TOKEN")).c_str());
    headers=curl_slist_append(headers,"Content-Type: application/json");
    vector<string> names{"exact","action_star","resource_prefix","resource_middle","like_indexed","like_dense","all_dense"};
    for(int c:{1,64}) for(int round:{1,2}) {
        for(auto& s:names) {
            bool heavy=s=="like_dense"||s=="all_dense";
            int n=heavy?(c==64?1024:256):100000, warm=heavy?(c==64?64:16):2048;
            vector<Sample> out;
            auto seconds=run(url,headers,c,jobs(s,warm,350000),jobs(s,n,(round-1)*100000),out);
            int errors=0,busy=0;for(auto& x:out){errors+=!x.ok;busy+=x.code==503;}
            printf("{\"scenario\":\"%s\",\"connections\":%d,\"round\":%d,\"requests\":%d,\"seconds\":%.7f,\"req_s\":%.2f,\"errors\":%d,\"http_503\":%d,\"decisions\":{",s.c_str(),c,round,n,seconds,n/seconds,errors,busy);
            for(int hit:{1,0}) {
                vector<double> v; long cand=0,eval=0;int mx=0;
                for(auto& x:out) if(x.ok&&x.hit==bool(hit)) {v.push_back(x.us);cand+=x.cand;eval+=x.eval;mx=max(mx,x.eval);}
                sort(v.begin(),v.end());
                if(v.size()) printf("\"%s\":{\"n\":%zu,\"p50_us\":%.2f,\"p99_us\":%.2f,\"candidates_mean\":%.2f,\"evaluated_mean\":%.2f,\"evaluated_max\":%d}",hit?"allow":"implicit_deny",v.size(),v[(v.size()*50+99)/100-1],v[(v.size()*99+99)/100-1],double(cand)/v.size(),double(eval)/v.size(),mx);
                if(hit) printf(",");
            }
            puts("}}");fflush(stdout);
            if(errors) return 1;
        }
        reverse(names.begin(),names.end());
    }
    curl_slist_free_all(headers);curl_global_cleanup();
}
