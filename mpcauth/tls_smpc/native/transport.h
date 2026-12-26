#pragma once
#include "emp-tool/emp-tool.h"
#include "emp-agmpc/emp-agmpc.h"
#include "smoke_test.h"
#include "json/json.h"
#include <memory>
#include <stdexcept>
#include <chrono>
#include <cstdlib>

// Reuse the existing opt-in verified EMP transport, without changing legacy users.
class NativeTransport {
    std::unique_ptr<NetIOMP<TLS_SMPC_N>> first, second;
    int party;
    bool persistent;
    std::string job;
    std::chrono::steady_clock::time_point started=std::chrono::steady_clock::now();
public:
    NativeTransport(int local_party, const Json::Value& cluster, const Json::Value& plan,
                    const Json::Value& local, const std::string& job_id, bool keep=false): party(local_party), persistent(keep), job(job_id) {
        std::vector<std::string> hosts(TLS_SMPC_N+1), names(TLS_SMPC_N+1);
        std::vector<int> bases(TLS_SMPC_N+1);
        for (int i = 1; i <= TLS_SMPC_N; ++i) {
            hosts[i] = cluster["participants"][i-1]["host"].asString();
            names[i] = cluster["participants"][i-1]["tls_server_name"].asString();
            bases[i] = plan["bases"][i-1]["base_port"].asInt();
        }
        auto make = [&](int group) {
            return new NetIOMP<TLS_SMPC_N>(party, hosts, names, bases,
                local["listen_host"].asString(), local["peer_ca_file"].asString(),
                local["cert_file"].asString(), local["key_file"].asString(), job, group);
        };
        first.reset(make(0));
        second.reset(make(1));
        if(!persistent && std::getenv("TLS_SMPC_METRICS") && std::string(std::getenv("TLS_SMPC_METRICS"))=="1")
            std::cerr<<"TLS_SMPC_PHASE_BARRIERS v1\n"<<std::flush;
    }

    ~NativeTransport() {
        if(!persistent && std::getenv("TLS_SMPC_METRICS") && std::string(std::getenv("TLS_SMPC_METRICS"))=="1") {
            Json::Value value;value["phase"]="transport";
            value["seconds"]=std::chrono::duration<double>(std::chrono::steady_clock::now()-started).count();
            value["sent_bytes"]=Json::Int64(first->count()+second->count());
            std::cerr<<"TLS_SMPC_METRIC "<<Json::FastWriter().write(value)<<std::flush;
        }
    }

    void channels(NetIOMP<TLS_SMPC_N>* ios[2]) { ios[0]=first.get(); ios[1]=second.get(); }
    void bind_job(const std::string& id) { job=id; barrier("runtime-job"); }
    void barrier(const std::string& stage) {
        // Small public tokens, on established authenticated channels. Every node
        // must have finished the same phase before any node continues.
        std::string own = sha256_hex(job + ":" + stage);
        for (int peer = 1; peer <= TLS_SMPC_N; ++peer)
            if (peer != party) first->send_data(peer, own.data(), own.size());
        first->flush();
        for (int peer = 1; peer <= TLS_SMPC_N; ++peer) if (peer != party) {
            char remote[64];
            first->recv_data(peer, remote, sizeof(remote));
            if (CRYPTO_memcmp(own.data(), remote, sizeof(remote)))
                throw std::runtime_error("collective phase mismatch");
        }
    }

    bool run(const std::vector<bool>& shares) {
        barrier("ready");
        NetIOMP<TLS_SMPC_N>* ios[2] = {first.get(), second.get()};
        bool equal = smoke_compute(ios, party, shares);
        barrier(equal ? "completed:equal" : "completed:different");
        return equal;
    }

    std::string run_crypto(const tlscrypto::Circuit& circuit, const std::vector<bool>& shares,
                           const std::function<std::vector<bool>()>& supply = {}) {
        barrier("crypto-ready");
        NetIOMP<TLS_SMPC_N>* ios[2] = {first.get(), second.get()};
        std::function<std::vector<bool>()> gated;
        if(supply)gated=[&](){barrier("crypto-prepared");return supply();};
        std::string local_output = crypto_compute(ios, party, circuit, shares, gated);
        // Exchange only completion tokens, never secret shares/private outputs or their hashes.
        barrier("crypto-completed");
        return local_output;
    }

    Json::Value run_aead(const tlsaead::Circuit& circuit, const std::vector<bool>& shares,
                         const std::function<std::vector<bool>()>& supply = {}) {
        barrier("aead-ready");
        NetIOMP<TLS_SMPC_N>* ios[2]={first.get(),second.get()};
        std::function<std::vector<bool>()> gated;
        if(supply)gated=[&](){barrier("aead-prepared");return supply();};
        auto result=aead_compute(ios,party,circuit,shares,gated);
        barrier("aead-completed");
        return result;
    }
};
