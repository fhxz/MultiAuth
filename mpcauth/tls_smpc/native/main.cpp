#include "smoke_test.h"
#include <algorithm>
#include <cmath>
#include <csignal>
#include <iostream>
#include <set>
#include <memory>
#include <stdexcept>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/resource.h>
#include <thread>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

namespace {
void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}
void members(const Json::Value& value, std::set<std::string> expected) {
    require(value.isObject(), "expected JSON object");
    auto names = value.getMemberNames();
    require(std::set<std::string>(names.begin(), names.end()) == expected, "unexpected JSON fields");
}
Json::Value parse(const std::string& text) {
    Json::CharReaderBuilder builder;
    builder["rejectDupKeys"] = true; builder["failIfExtra"] = true;
    std::unique_ptr<Json::CharReader> reader(builder.newCharReader());
    Json::Value value; std::string error;
    require(reader->parse(text.data(), text.data()+text.size(), &value, &error), "invalid JSON");
    return value;
}
bool hex(const Json::Value& value, size_t length) {
    if (!value.isString() || value.asString().size() != length) return false;
    auto s = value.asString();
    return std::all_of(s.begin(), s.end(), [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}
bool identifier(const Json::Value& value) {
    if (!value.isString() || value.asString().empty() || value.asString().size() > 253) return false;
    auto s = value.asString();
    return std::all_of(s.begin(), s.end(), [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_';
    });
}
void address(const Json::Value& value, bool wildcard=false) {
    in_addr parsed;
    require(value.isString() && inet_pton(AF_INET, value.asCString(), &parsed) == 1, "invalid IPv4 address");
    auto number = ntohl(parsed.s_addr);
    require((wildcard || number != 0) && number != 0xffffffff && (number >> 28) != 14, "invalid endpoint address");
}
int port(const Json::Value& value) {
    require(value.isInt() && !value.isBool() && value.asInt() >= 1 && value.asInt() <= 65535, "invalid port");
    return value.asInt();
}
void timeout_handler(int) { _exit(124); }

Json::Value describe() {
    Json::Value value;
    value["protocol"] = NATIVE_PROTOCOL;
    value["party_count"] = TLS_SMPC_N;
    value["input_bytes"] = SMOKE_BITS/8;
    value["circuit_digest"] = smoke_digest();
    value["transport"] = "tls-smpc-emp-port-map/v1";
    value["tls_session_available"] = false;
    return value;
}

void credentials(const Json::Value& local, const std::string& name) {
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(SSL_CTX_new(TLS_method()), SSL_CTX_free);
    require(ctx && SSL_CTX_load_verify_locations(ctx.get(), local["peer_ca_file"].asCString(), nullptr) == 1
        && SSL_CTX_use_certificate_chain_file(ctx.get(), local["cert_file"].asCString()) == 1
        && SSL_CTX_use_PrivateKey_file(ctx.get(), local["key_file"].asCString(), SSL_FILETYPE_PEM) == 1
        && SSL_CTX_check_private_key(ctx.get()) == 1, "invalid local TLS credentials");
    X509* certificate = SSL_CTX_get0_certificate(ctx.get());
    require(certificate && X509_check_host(certificate, name.data(), name.size(),
        X509_CHECK_FLAG_NEVER_CHECK_SUBJECT | X509_CHECK_FLAG_NO_WILDCARDS, nullptr) == 1, "local certificate identity mismatch");
}
}

namespace {
// One exact public descriptor per lane: plan and execution share the graph.
// Fresh session constants remain part of the key; no secret state is cached.
Json::Value cached_crypto_descriptor, cached_aead_descriptor;
tlscrypto::Circuit cached_crypto;
tlsaead::Circuit cached_aead;
const tlscrypto::Circuit& crypto_graph(const Json::Value& descriptor) {
    if(cached_crypto_descriptor!=descriptor || cached_crypto.gates.empty()) {
        cached_crypto=tlscrypto::build(descriptor,TLS_SMPC_N);
        cached_crypto_descriptor=descriptor;
    }
    return cached_crypto;
}
const tlsaead::Circuit& aead_graph(const Json::Value& descriptor) {
    if(cached_aead_descriptor!=descriptor || cached_aead.core.gates.empty()) {
        cached_aead=tlsaead::build(descriptor,TLS_SMPC_N);
        cached_aead_descriptor=descriptor;
    }
    return cached_aead;
}
std::string input_line() {
    std::string line;char character;
    while(std::cin.get(character)&&character!='\n') {
        require(line.size()<1024*1024,"input too large");line.push_back(character);
    }
    return line;
}
}
int execute(const std::string& command, const std::string& line) {
    try {
        bool prepared=command=="--crypto-prepare" || command=="--aead-prepare";
        bool crypto=command=="--crypto" || command=="--crypto-prepare";
        bool aead=command=="--aead" || command=="--aead-prepare";
        bool initialize=command=="--runtime-init";
        require(command=="--smoke" || crypto || aead || initialize || command=="--crypto-plan" || command=="--aead-plan",
                "invalid native command");
        auto input=parse(line);
        if(command=="--crypto-plan" || command=="--aead-plan") {
            auto description=command=="--crypto-plan"?crypto_graph(input).description():aead_graph(input).description();
            std::cout<<Json::FastWriter().write(description)<<std::flush;
            return 0;
        }
        if(initialize)members(input,{"public_json","job_id","local"});
        else if (prepared) members(input, {"public_json", "job_id", "local", "lease_seconds"});
        else if (crypto || aead) members(input, {"public_json", "job_id", "local", "key_share", "data_share"});
        else members(input, {"public_json", "job_id", "local", "left_share", "right_share"});
        require(input["public_json"].isString() && hex(input["job_id"], 64), "invalid public job");
        std::string public_json = input["public_json"].asString();
        require(sha256_hex(public_json) == input["job_id"].asString(), "public job digest mismatch");
        auto job = parse(public_json);
        tlscrypto::Circuit crypto_circuit;
        tlsaead::Circuit aead_circuit;
        if (aead) {
            members(job, {"protocol", "session", "session_id", "transport", "circuit_digest", "operation", "operation_id"});
            aead_circuit=aead_graph(job["operation"]);
            require(job["protocol"]==tlsaead::PROTOCOL && job["circuit_digest"]==aead_circuit.digest()
                && job["operation"]["session_id"]==job["session_id"] && hex(job["operation_id"],64),"AEAD job mismatch");
        } else if (crypto) {
            members(job, {"protocol", "session", "session_id", "transport", "circuit_digest", "operation", "operation_id"});
            crypto_circuit = crypto_graph(job["operation"]);
            require(job["protocol"] == tlscrypto::PROTOCOL && job["circuit_digest"] == crypto_circuit.digest()
                && job["operation"]["session_id"] == job["session_id"] && hex(job["operation_id"],64), "crypto job mismatch");
        } else {
            members(job, {"protocol", "session", "session_id", "transport", "circuit_digest"});
            require(job["protocol"] == NATIVE_PROTOCOL && job["circuit_digest"] == smoke_digest(), "native protocol/circuit mismatch");
        }
        require(hex(job["session_id"],64), "invalid session id");
        const auto& session = job["session"];
        members(session, {"api", "cluster", "application", "task_id", "nonce", "target", "timeout_seconds"});
        require(session["api"] == "tls-smpc-api/v1" && hex(session["task_id"], 64) && hex(session["nonce"], 64), "invalid session metadata");
        require(session["timeout_seconds"].isNumeric(), "invalid timeout");
        double seconds = session["timeout_seconds"].asDouble();
        require(std::isfinite(seconds) && seconds > 0 && seconds <= 3600, "invalid timeout");
        alarm(static_cast<unsigned>(std::ceil(seconds)));
        const auto& cluster = session["cluster"];
        members(cluster, {"schema", "cluster_id", "participation", "relay_id", "participants"});
        require(cluster["schema"] == "tls-smpc-cluster/v1" && cluster["participation"] == "all"
            && cluster["participants"].isArray() && cluster["participants"].size() == TLS_SMPC_N, "participant count/schema mismatch");
        const auto& plan = job["transport"];
        members(plan, {"schema", "cluster_digest", "bases"});
        require(plan["schema"] == "tls-smpc-emp-port-map/v1" && hex(plan["cluster_digest"], 64)
            && plan["bases"].isArray() && plan["bases"].size() == TLS_SMPC_N, "invalid transport map");
        std::set<std::string> ids, names;
        std::set<std::pair<std::string, int>> endpoints;
        auto insert = [&](const std::string& host, int number) {
            require(endpoints.insert({host, number}).second, "overlapping transport endpoint");
        };
        for (int i = 0; i < TLS_SMPC_N; ++i) {
            const auto& node = cluster["participants"][i];
            members(node, {"id", "index", "host", "control_port", "mpc_port", "tls_server_name"});
            require(node["index"].isInt() && node["index"].asInt() == i+1 && identifier(node["id"])
                && identifier(node["tls_server_name"]), "invalid participant identity/order");
            require(ids.insert(node["id"].asString()).second && names.insert(node["tls_server_name"].asString()).second, "duplicate identity");
            address(node["host"]);
            insert(node["host"].asString(), port(node["control_port"]));
            insert(node["host"].asString(), port(node["mpc_port"]));
            members(plan["bases"][i], {"participant_id", "base_port"});
            require(plan["bases"][i]["participant_id"] == node["id"], "transport participant mismatch");
            port(plan["bases"][i]["base_port"]);
        }
        require(cluster["relay_id"].isString() && ids.count(cluster["relay_id"].asString()), "invalid relay identity");
        for (int j = 1; j <= TLS_SMPC_N; ++j) for (int i = 1; i < j; ++i)
            for (int g = 0; g < 2; ++g) for (int c = 0; c < 2; ++c) {
                long long number = plan["bases"][j-1]["base_port"].asInt() + 2LL*g*(TLS_SMPC_N*1LL*TLS_SMPC_N+1)
                    + 2LL*(i*1LL*TLS_SMPC_N+j)+c;
                require(number <= 65535, "derived port overflow");
                insert(cluster["participants"][j-1]["host"].asString(), static_cast<int>(number));
            }
        const auto& local = input["local"];
        members(local, {"participant_id", "listen_host", "peer_ca_file", "cert_file", "key_file"});
        require(local["participant_id"].isString() && ids.count(local["participant_id"].asString()), "local node not in cluster");
        address(local["listen_host"], true);
        for (auto key : {"peer_ca_file", "cert_file", "key_file"})
            require(local[key].isString() && !local[key].asString().empty(), "missing credential path");
        int party = 1;
        while (cluster["participants"][party-1]["id"] != local["participant_id"]) ++party;
        static Json::Value initialized_local;
        if(!native_runtime_active()) credentials(local, cluster["participants"][party-1]["tls_server_name"].asString());
        else require(initialized_local==local,"runtime local credentials changed");
        if(initialize) {
            initialize_native_runtime(party,cluster,plan,local,input["job_id"].asString());
            initialized_local=local;
            Json::Value ready;ready["job_id"]=input["job_id"];ready["status"]="initialized";
            std::cout<<"TLS_SMPC_RUNTIME_READY "<<Json::FastWriter().write(ready)<<std::flush;
            alarm(0);return 0;
        }
        std::vector<bool> shares;
        if (prepared) {
            require(input["lease_seconds"].isUInt() && input["lease_seconds"].asUInt()>=1
                && input["lease_seconds"].asUInt()<=3600,"invalid preparation lease");
        } else if (aead) {
            const auto& op=job["operation"];
            require(hex(input["key_share"],32) && hex(input["data_share"],
                op["data_kind"]=="secret"?2*op["data_bytes"].asInt():0),"invalid local AEAD shares");
            std::string encoded=input["key_share"].asString()+input["data_share"].asString();
            if(aead_circuit.input_check)encoded+=op["data_hex"].asString()+op["nonce_hex"].asString()+op["aad_hex"].asString()+op["tag_hex"].asString();
            shares=tlscrypto::decode_bits(encoded);
        } else if (crypto) {
            const auto& op = job["operation"];
            require(hex(input["key_share"],2*op["key_bytes"].asInt()) && hex(input["data_share"],
                op["data_kind"]=="secret" ? 2*op["data_bytes"].asInt() : 0), "invalid local crypto shares");
            shares = tlscrypto::decode_bits(input["key_share"].asString()+input["data_share"].asString());
        } else {
            require(hex(input["left_share"],32) && hex(input["right_share"],32), "shares must each contain exactly 128 bits");
            shares = tlscrypto::decode_bits(input["left_share"].asString()+input["right_share"].asString());
        }
        auto original = std::cout.rdbuf(std::cerr.rdbuf());
        // All MPC/transport objects are destroyed before the success record.
        Json::Value result;
            std::function<std::vector<bool>()> supply;
            if(prepared)supply=[&]() {
                Json::Value ready;ready["job_id"]=input["job_id"];ready["status"]="ready";
                alarm(input["lease_seconds"].asUInt());
                std::ostream channel(original);
                channel<<"TLS_SMPC_PREPARED "<<Json::FastWriter().write(ready)<<std::flush;
                std::string online;char ch;
                while(std::cin.get(ch)&&ch!='\n') {
                    require(online.size()<1024*1024,"online input too large");online.push_back(ch);
                }
                auto values=parse(online);
                if(aead)members(values,{"job_id","key_share","data_share","operation"});
                else members(values,{"job_id","key_share","data_share"});
                require(values["job_id"]==input["job_id"],"prepared job mismatch");
                const auto& op=job["operation"];
                require(hex(values["key_share"],(aead?32:2*op["key_bytes"].asInt())) &&
                    hex(values["data_share"],op["data_kind"]=="secret"?2*op["data_bytes"].asInt():0),
                    "invalid prepared online input");
                alarm(static_cast<unsigned>(std::ceil(seconds)));
                std::string encoded=values["key_share"].asString()+values["data_share"].asString();
                if(aead) {
                    const auto& actual=values["operation"];
                    auto online_circuit=tlsaead::build(actual,TLS_SMPC_N);
                    require(online_circuit.digest()==aead_circuit.digest(),"prepared AEAD circuit mismatch");
                    auto shape=actual;
                    for(auto name:{"data_hex","nonce_hex","aad_hex","tag_hex"})
                        shape[name]=std::string(actual[name].asString().size(),'0');
                    require(shape==op,"prepared AEAD shape/binding mismatch");
                    require(actual["online_public"].asBool(),"prepared AEAD requires checked public inputs");
                    encoded+=actual["data_hex"].asString()+actual["nonce_hex"].asString()
                        +actual["aad_hex"].asString()+actual["tag_hex"].asString();
                    // Operation identity remains that of the actual online descriptor.
                    // Match Python sorted, compact canonical JSON.
                    Json::StreamWriterBuilder writer;writer["indentation"]="";
                    job["operation_id"]=sha256_hex(Json::writeString(writer,actual));
                }
                return tlscrypto::decode_bits(encoded);
            };
        if (aead) {
            result=run_aead_transport(party,cluster,plan,local,input["job_id"].asString(),aead_circuit,shares,supply);
            result["operation_id"]=job["operation_id"];
        } else if (crypto) {
            auto share = run_crypto_transport(party,cluster,plan,local,input["job_id"].asString(),crypto_circuit,shares,supply);
            result = crypto_circuit.description();
            result["operation_id"] = job["operation_id"];
            result[crypto_circuit.output_party==0 ? "public_hex" : crypto_circuit.output_party!=-1 ? "private_hex" : "share_hex"] = share; // private local pipe ONLY
        } else {
            bool equal = run_native_transport(party, cluster, plan, local, input["job_id"].asString(), shares);
            result = describe();
            result["diagnostic_equal"] = equal;
        }
        std::cout.rdbuf(original);
        result["job_id"] = input["job_id"];
        result["session_id"] = job["session_id"];
        result["participant_id"] = local["participant_id"];
        result["status"] = "completed";
        std::cout << (aead ? "TLS_SMPC_AEAD_RESULT " : crypto ? "TLS_SMPC_CRYPTO_RESULT " : "TLS_SMPC_SMOKE_RESULT ")
                  << Json::FastWriter().write(result) << std::flush;
        alarm(0);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "native diagnostic failed: " << error.what() << '\n';
        return 2;
    }
}

int main(int argc,char** argv) {
    signal(SIGPIPE,SIG_IGN);signal(SIGALRM,timeout_handler);
    rlimit no_core={0,0};setrlimit(RLIMIT_CORE,&no_core);
    try {
        require(argc==2,"expected native command");
        const std::string command=argv[1];
        if(command=="--describe") { std::cout<<Json::FastWriter().write(describe());return 0; }
        bool persistent=command=="--runtime";
        if(persistent || command=="--crypto-prepare" || command=="--aead-prepare") {
            pid_t parent=getppid();require(parent>1,"preprocessing parent unavailable");
            std::thread([parent](){while(getppid()==parent)usleep(100000);_exit(125);}).detach();
        }
        if(!persistent) { alarm(10);return execute(command,input_line()); }
        while(true) {
            alarm(3600);auto line=input_line();
            if(line.empty() && std::cin.eof())return 0;
            auto frame=parse(line);members(frame,{"command","payload"});
            require(frame["command"].isString() && frame["payload"].isObject(),"invalid runtime frame");
            auto op=frame["command"].asString();
            require(op=="--runtime-init" || op=="--crypto-plan" || op=="--aead-plan" ||
                    op=="--crypto-prepare" || op=="--aead-prepare","unsupported runtime operation");
            require(native_runtime_active() || op=="--runtime-init","runtime must initialize first");
            alarm(30);
            int status=execute(op,Json::FastWriter().write(frame["payload"]));
            if(status)return status; // A failed lane is discarded, never resumed.
        }
    } catch(const std::exception& error) {
        std::cerr<<"native runtime failed: "<<error.what()<<'\n';return 2;
    }
}
