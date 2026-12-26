#include "transport.h"
#include "metrics.h"
#include <openssl/sha.h>
#include <set>

using namespace emp;

namespace {
struct Runtime {
    Json::Value cluster, plan, local;
    int party;
    std::unique_ptr<NativeTransport> transport;
    std::unique_ptr<ThreadPool> pool;
    std::unique_ptr<FpreMP<TLS_SMPC_N>> fpre;
    std::set<std::string> used;
};
std::unique_ptr<Runtime> runtime;
NativeTransport& bind_runtime(int party, const Json::Value& cluster, const Json::Value& plan,
                              const Json::Value& local, const std::string& job) {
    if(runtime->party!=party || runtime->cluster!=cluster || runtime->plan!=plan || runtime->local!=local)
        throw std::runtime_error("runtime configuration changed");
    if(!runtime->used.insert(job).second)throw std::runtime_error("runtime job already consumed");
    runtime->transport->bind_job(job);
    std::cerr<<"TLS_SMPC_PHASE_BARRIERS v1\n"<<std::flush;
    return *runtime->transport;
}
void detailed_metrics(const CMPC<TLS_SMPC_N>& mpc) {
    native_timing("setup_ot",mpc.setup_ot_seconds);
    native_timing("setup_buffers",mpc.setup_buffers_seconds);
    native_timing("independent_triples",mpc.independent_triples_seconds,mpc.independent_triples_bytes);
    native_timing("garbled_tables",0,mpc.garbled_table_bytes);
    native_timing("independent_bits",mpc.independent_bits_seconds);
    native_timing("independent_check",mpc.independent_check_seconds);
}
}
bool native_runtime_active() { return bool(runtime); }
void initialize_native_runtime(int party, const Json::Value& cluster, const Json::Value& plan,
                               const Json::Value& local, const std::string& epoch) {
    if(runtime)throw std::runtime_error("runtime already initialized");
    auto ctx=std::unique_ptr<Runtime>(new Runtime);
    ctx->party=party;ctx->cluster=cluster;ctx->plan=plan;ctx->local=local;
    auto start=std::chrono::steady_clock::now();
    ctx->transport.reset(new NativeTransport(party,cluster,plan,local,epoch,true));
    native_timing("init_transport",CMPC<TLS_SMPC_N>::elapsed(start));
    ctx->transport->barrier("runtime-init");
    start=std::chrono::steady_clock::now();
    ctx->pool.reset(new ThreadPool(2*TLS_SMPC_N+2));
    native_timing("init_threads",CMPC<TLS_SMPC_N>::elapsed(start));
    NetIOMP<TLS_SMPC_N>* ios[2];ctx->transport->channels(ios);
    { MPCMetric metric(ios,"init_base_ot");
      ctx->fpre.reset(new FpreMP<TLS_SMPC_N>(ios,ctx->pool.get(),party));metric.synchronize(party); }
    // Streams and private Delta live only in this process/epoch. Never reseed,
    // serialize, clone, roll back, or concurrently use this FpreMP instance.
    ctx->transport->barrier("runtime-initialized");
    runtime=std::move(ctx);
}

// Keep EMP in one translation unit: its vendored headers define non-inline functions.
bool run_native_transport(int party, const Json::Value& cluster, const Json::Value& plan,
                          const Json::Value& local, const std::string& job,
                          const std::vector<bool>& shares) {
    NativeTransport transport(party, cluster, plan, local, job);
    return transport.run(shares);
}

std::string run_crypto_transport(int party, const Json::Value& cluster, const Json::Value& plan,
                                const Json::Value& local, const std::string& job,
                                const tlscrypto::Circuit& circuit, const std::vector<bool>& shares,
                                const std::function<std::vector<bool>()>& supply) {
    if(runtime) {
        auto& transport=bind_runtime(party,cluster,plan,local,job);
        NetIOMP<TLS_SMPC_N>* ios[2];transport.channels(ios);
        MPCMetric metric(ios,"transport");
        return transport.run_crypto(circuit,shares,supply);
    }
    NativeTransport transport(party, cluster, plan, local, job);
    return transport.run_crypto(circuit, shares, supply);
}

Json::Value run_aead_transport(int party, const Json::Value& cluster, const Json::Value& plan,
                              const Json::Value& local, const std::string& job,
                              const tlsaead::Circuit& circuit, const std::vector<bool>& shares,
                              const std::function<std::vector<bool>()>& supply) {
    if(runtime) {
        auto& transport=bind_runtime(party,cluster,plan,local,job);
        NetIOMP<TLS_SMPC_N>* ios[2];transport.channels(ios);
        MPCMetric metric(ios,"transport");
        return transport.run_aead(circuit,shares,supply);
    }
    NativeTransport transport(party,cluster,plan,local,job);
    return transport.run_aead(circuit,shares,supply);
}

Json::Value aead_compute(NetIOMP<TLS_SMPC_N>* ios[2],int party,
                         const tlsaead::Circuit& spec,const std::vector<bool>& initial,
                         const std::function<std::vector<bool>()>& supply) {
    const auto& c=spec.core;
    if(!supply&&initial.size()!=static_cast<size_t>(c.local_bits))throw std::runtime_error("AEAD input length mismatch");
    BristolFormat circuit(c.gates.size()/4,c.inputs+c.gates.size()/4,c.inputs,0,c.outputs,
                          const_cast<int*>(c.gates.data()));
    std::unique_ptr<ThreadPool> own_pool;
    if(!runtime)own_pool.reset(new ThreadPool(2*TLS_SMPC_N+2));
    ThreadPool& pool=runtime ? *runtime->pool : *own_pool;
    std::unique_ptr<CMPC<TLS_SMPC_N>> holder;
    { MPCMetric metric(ios,"setup"); holder.reset(new CMPC<TLS_SMPC_N>(ios,&pool,party,&circuit,nullptr,40,runtime?runtime->fpre.get():nullptr)); metric.synchronize(party); }
    auto& mpc=*holder;
    { MPCMetric metric(ios,"preprocess_independent"); mpc.function_independent(); metric.synchronize(party); }
    { MPCMetric metric(ios,"preprocess_dependent"); mpc.function_dependent(); metric.synchronize(party); }
    detailed_metrics(mpc);
    if(supply)mpc.release_preprocessing_buffers();
    auto local=supply?supply():initial;
    if(local.size()!=static_cast<size_t>(c.local_bits))throw std::runtime_error("AEAD input length mismatch");
    FlexIn<TLS_SMPC_N> input(c.inputs,party);
    FlexOut<TLS_SMPC_N> output(c.outputs,party);
    for(int i=0;i<c.inputs;++i) {
        int owner=i/c.local_bits+1;input.assign_party(i,owner);
        if(owner==party)input.assign_plaintext_bit(i,local[i%c.local_bits]);
    }
    for(int i=0;i<c.outputs;++i)output.assign_party(i,i<spec.public_bits?0:-1);
    { MPCMetric metric(ios,"online"); mpc.online(&input,&output); metric.synchronize(party); }
    if(spec.input_check&&!output.get_plaintext_bit(0))throw std::runtime_error("AEAD public inputs disagree");
    if(spec.tag_check&&!output.get_plaintext_bit(spec.input_check?1:0))throw std::runtime_error("AEAD authentication failed");
    Json::Value result=spec.description();
    std::vector<bool> bits;
    if(spec.mode=="gcm-encrypt") {
        for(int i=spec.input_check?1:0;i<c.outputs;++i)bits.push_back(output.get_plaintext_bit(i));
        auto encoded=tlscrypto::encode_bits(bits);
        result["ciphertext_hex"]=encoded.substr(0,encoded.size()-32);
        result["tag_hex"]=encoded.substr(encoded.size()-32);
    } else {
        for(int i=spec.public_bits;i<c.outputs;++i)bits.push_back(output.get_authenticated_bitshare(i).bit_share);
        result["share_hex"]=tlscrypto::encode_bits(bits);
    }
    return result;
}

std::string crypto_compute(NetIOMP<TLS_SMPC_N>* ios[2], int party,
                           const tlscrypto::Circuit& c, const std::vector<bool>& initial,
                           const std::function<std::vector<bool>()>& supply) {
    if (!supply && initial.size() != static_cast<size_t>(c.local_bits)) throw std::runtime_error("crypto input length mismatch");
    BristolFormat circuit(c.gates.size()/4, c.inputs+c.gates.size()/4, c.inputs, 0, c.outputs,
                          const_cast<int*>(c.gates.data()));
    std::unique_ptr<ThreadPool> own_pool;
    if(!runtime)own_pool.reset(new ThreadPool(2*TLS_SMPC_N+2));
    ThreadPool& pool=runtime ? *runtime->pool : *own_pool;
    std::unique_ptr<CMPC<TLS_SMPC_N>> holder;
    { MPCMetric metric(ios,"setup"); holder.reset(new CMPC<TLS_SMPC_N>(ios,&pool,party,&circuit,nullptr,40,runtime?runtime->fpre.get():nullptr)); metric.synchronize(party); }
    auto& mpc=*holder;
    { MPCMetric metric(ios,"preprocess_independent"); mpc.function_independent(); metric.synchronize(party); }
    { MPCMetric metric(ios,"preprocess_dependent"); mpc.function_dependent(); metric.synchronize(party); }
    detailed_metrics(mpc);
    if(supply)mpc.release_preprocessing_buffers();
    std::vector<bool> local = supply ? supply() : initial;
    if (local.size() != static_cast<size_t>(c.local_bits)) throw std::runtime_error("crypto input length mismatch");
    FlexIn<TLS_SMPC_N> input(c.inputs,party);
    FlexOut<TLS_SMPC_N> output(c.outputs,party);
    for(int wire=0;wire<c.inputs;++wire) {
        int owner=wire/c.local_bits+1;
        input.assign_party(wire,owner);
        if(owner==party) input.assign_plaintext_bit(wire,local.at(wire%c.local_bits));
    }
    // Positive recipient indices open only to that party inside EMP. Never PUBLIC (0).
    if(c.output_party!= -1 && c.output_party!= -2 && (c.output_party<0 || c.output_party>TLS_SMPC_N))
        throw std::runtime_error("invalid crypto output recipient");
    if(c.output_party==-2 && c.outputs!=TLS_SMPC_N*256)throw std::runtime_error("invalid private batch layout");
    for(int bit=0;bit<c.outputs;++bit) output.assign_party(bit,c.output_party==-2?bit/256+1:c.output_party);
    { MPCMetric metric(ios,"online"); mpc.online(&input,&output); metric.synchronize(party); }
    std::vector<bool> share;
    for(int bit=0;bit<c.outputs;++bit) {
        if(c.output_party== -1) share.push_back(output.get_authenticated_bitshare(bit).bit_share);
        else if(c.output_party==0 || c.output_party==party || (c.output_party==-2 && bit/256+1==party)) share.push_back(output.get_plaintext_bit(bit));
    }
    // Export only the XOR bits at the API boundary; MACs/Delta stay inside this run.
    return tlscrypto::encode_bits(share);
}

std::string sha256_hex(const std::string& value) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(value.data()), value.size(), hash);
    const char* alphabet = "0123456789abcdef";
    std::string result;
    for (auto byte : hash) { result += alphabet[byte >> 4]; result += alphabet[byte & 15]; }
    return result;
}

std::vector<int> smoke_gates() {
    std::vector<int> gates, equal;
    int next = TLS_SMPC_N * 2 * SMOKE_BITS;
    auto gate = [&](int a, int b, int kind) {
        int out = next++;
        gates.insert(gates.end(), {a, b, out, kind});
        return out;
    };
    for (int bit = 0; bit < SMOKE_BITS; ++bit) {
        int difference = gate(bit, SMOKE_BITS + bit, XOR_GATE);
        for (int p = 1; p < TLS_SMPC_N; ++p) {
            int offset = p * 2 * SMOKE_BITS;
            int other = gate(offset + bit, offset + SMOKE_BITS + bit, XOR_GATE);
            difference = gate(difference, other, XOR_GATE);
        }
        equal.push_back(gate(difference, 0, NOT_GATE));
    }
    while (equal.size() > 1) {
        std::vector<int> layer;
        for (size_t i = 0; i < equal.size(); i += 2)
            layer.push_back(gate(equal[i], equal[i+1], AND_GATE));
        equal.swap(layer);
    }
    return gates;
}

std::string smoke_digest() {
    std::string canonical = std::string(NATIVE_PROTOCOL) + ":" + std::to_string(TLS_SMPC_N);
    for (int value : smoke_gates()) canonical += ":" + std::to_string(value);
    return sha256_hex(canonical);
}

bool smoke_compute(NetIOMP<TLS_SMPC_N>* ios[2], int party, const std::vector<bool>& local) {
    auto gates = smoke_gates();
    int inputs = TLS_SMPC_N * 2 * SMOKE_BITS;
    BristolFormat circuit(gates.size()/4, inputs + gates.size()/4, inputs, 0, 1, gates.data());
    ThreadPool pool(2 * TLS_SMPC_N + 2);
    std::unique_ptr<CMPC<TLS_SMPC_N>> holder;
    { MPCMetric metric(ios,"setup"); holder.reset(new CMPC<TLS_SMPC_N>(ios,&pool,party,&circuit)); metric.synchronize(party); }
    auto& mpc=*holder;
    { MPCMetric metric(ios,"preprocess_independent"); mpc.function_independent(); metric.synchronize(party); }
    { MPCMetric metric(ios,"preprocess_dependent"); mpc.function_dependent(); metric.synchronize(party); }
    FlexIn<TLS_SMPC_N> input(inputs, party);
    FlexOut<TLS_SMPC_N> output(1, party);
    for (int wire = 0; wire < inputs; ++wire) {
        int owner = wire / (2 * SMOKE_BITS) + 1;
        input.assign_party(wire, owner);
        if (owner == party) input.assign_plaintext_bit(wire, local.at(wire % (2 * SMOKE_BITS)));
    }
    output.assign_party(0, 0);
    { MPCMetric metric(ios,"online"); mpc.online(&input, &output); metric.synchronize(party); }
    return output.get_plaintext_bit(0);
}
