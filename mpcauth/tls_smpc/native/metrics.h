#pragma once
#include <chrono>
#include <cstdlib>
#include <iostream>

// One native process per job. Counters are sampled only after EMP worker joins.
class MPCMetric {
    NetIOMP<TLS_SMPC_N>** ios;
    const char* phase;
    int64_t before;
    std::chrono::steady_clock::time_point started;
    bool enabled;
public:
    MPCMetric(NetIOMP<TLS_SMPC_N>* channels[2], const char* name):ios(channels),phase(name),
        before(channels[0]->count()+channels[1]->count()), started(std::chrono::steady_clock::now()),
        enabled(std::getenv("TLS_SMPC_METRICS") && std::string(std::getenv("TLS_SMPC_METRICS"))=="1") {}
    // Without an end barrier a fast party charges waiting for another party's
    // preprocessing to online(). Align boundaries only in measurement mode.
    void synchronize(int party) {
        if(!enabled || (std::getenv("TLS_SMPC_DIAGNOSTIC_BARRIERS") &&
            std::string(std::getenv("TLS_SMPC_DIAGNOSTIC_BARRIERS"))=="0"))return;
        std::string token=std::string("tls-smpc-metric:")+phase;
        ios[0]->flush();ios[1]->flush();
        for(int peer=1;peer<=TLS_SMPC_N;++peer)
            if(peer!=party)ios[0]->send_data(peer,token.data(),token.size());
        ios[0]->flush();
        for(int peer=1;peer<=TLS_SMPC_N;++peer)if(peer!=party) {
            std::string remote(token.size(),'\0');
            ios[0]->recv_data(peer,&remote[0],remote.size());
            if(remote!=token)throw std::runtime_error("metric phase mismatch");
        }
    }
    ~MPCMetric() {
        if(!enabled)return;
        Json::Value v;v["phase"]=phase;
        v["seconds"]=std::chrono::duration<double>(std::chrono::steady_clock::now()-started).count();
        v["sent_bytes"]=Json::Int64(ios[0]->count()+ios[1]->count()-before);
        std::cerr<<"TLS_SMPC_METRIC "<<Json::FastWriter().write(v)<<std::flush;
    }
};

inline void native_timing(const char* phase, double seconds, int64_t sent_bytes=0) {
    if(!std::getenv("TLS_SMPC_METRICS") || std::string(std::getenv("TLS_SMPC_METRICS"))!="1")return;
    Json::Value v;v["phase"]=phase;v["seconds"]=seconds;v["sent_bytes"]=Json::Int64(sent_bytes);
    std::cerr<<"TLS_SMPC_METRIC "<<Json::FastWriter().write(v)<<std::flush;
}
