// Each node supplies only its own four 256-bit shares, over stdin (never argv).
#include "emp-tool/emp-tool.h"
#include "emp-agmpc/emp-agmpc.h"
#include "json/json.h"
#include <chrono>
#include <csignal>
#include <iostream>
#include <stdexcept>

using namespace emp;
constexpr int N = PAPER_AUTH_PARTIES;
const char *protocol = "paper-auth-qa-owned-input/v1";

std::vector<int> circuit_gates() {
    std::vector<int> gates, equal;
    int next = N * 1024;
    auto gate = [&](int a, int b, int type) {
        int out = next++;
        gates.insert(gates.end(), {a, b, out, type});
        return out;
    };
    // Per party: registered Q,A; candidate Q,A. Bits are MSB first per byte.
    for (int field = 0; field < 2; ++field) for (int bit = 0; bit < 256; ++bit) {
        int difference = gate(field*256+bit, (field+2)*256+bit, XOR_GATE);
        for (int p = 1; p < N; ++p) {
            int local = gate(p*1024+field*256+bit, p*1024+(field+2)*256+bit, XOR_GATE);
            difference = gate(difference, local, XOR_GATE);
        }
        equal.push_back(gate(difference, 0, NOT_GATE));
    }
    while (equal.size() > 1) {
        std::vector<int> layer;
        for (size_t i = 0; i < equal.size(); i += 2)
            layer.push_back(i+1 < equal.size() ? gate(equal[i], equal[i+1], AND_GATE) : equal[i]);
        equal.swap(layer);
    }
    return gates;
}

std::string circuit_digest(const std::vector<int>& gates) {
    // Canonical text, independent of native endianness and vector storage.
    std::string text = std::string(protocol) + ":" + std::to_string(N);
    for (int x : gates) text += ":" + std::to_string(x);
    unsigned char digest[32];
    Hash::hash_once(digest, text.data(), text.size());
    const char *hex = "0123456789abcdef";
    std::string result;
    for (auto b : digest) { result += hex[b >> 4]; result += hex[b & 15]; }
    return result;
}

int nibble(char c) {
    if (c >= '0' && c <= '9') return c-'0';
    if (c >= 'a' && c <= 'f') return c-'a'+10;
    throw std::runtime_error("invalid share hex");
}

using Clock = std::chrono::steady_clock;

Json::UInt64 nanos(Clock::time_point start) {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - start).count();
}

std::vector<bool> input_bits(const Json::Value& shares) {
    if (!shares.isArray() || shares.size() != 4) throw std::runtime_error("expected four local shares");
    std::vector<bool> bits;
    for (const auto& field : shares) {
        std::string hex = field.asString();
        if (hex.size() != 64) throw std::runtime_error("share must contain 256 bits");
        for (size_t i = 0; i < hex.size(); i += 2) {
            int byte = nibble(hex[i])*16 + nibble(hex[i+1]);
            for (int b = 7; b >= 0; --b) bits.push_back((byte >> b) & 1);
        }
    }
    return bits;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    try {
        auto gates = circuit_gates();
        std::string digest = circuit_digest(gates);
        Json::Value result;
        result["protocol"] = protocol;
        result["server_count"] = N;
        result["circuit_digest"] = digest;
        if (argc == 2 && std::string(argv[1]) == "--describe") {
            std::cout << Json::FastWriter().write(result);
            return 0;
        }
        const bool benchmark = argc == 2 && std::string(argv[1]) == "--benchmark";
        Json::Value job;
        Json::Reader reader;
        std::string line;
        std::getline(std::cin, line);
        if (line.size() > 65536 || !reader.parse(line, job)) throw std::runtime_error("invalid MPC input");
        int party = job["party"].asInt();
        if (party < 1 || party > N || job["servers"].size() != N
            || (!benchmark && job["shares"].size() != 4) || job["circuit_digest"].asString() != digest
            || job["job_id"].asString().size() != 64) throw std::runtime_error("MPC configuration mismatch");
        auto bits = benchmark ? std::vector<bool>{} : input_bits(job["shares"]);
        std::vector<std::string> hosts(N+1), names(N+1);
        std::vector<int> bases(N+1);
        for (int i = 1; i <= N; ++i) {
            const auto& server = job["servers"][i-1];
            hosts[i] = server["host"].asString();
            names[i] = server["tls_server_name"].asString();
            bases[i] = server["mpc_base_port"].asInt();
        }
        // Backend diagnostics go to stderr. One marked JSON result goes to stdout.
        auto original = std::cout.rdbuf(std::cerr.rdbuf());
        std::ostream response(original);
        const auto network_start = Clock::now();
        NetIOMP<N> io(party, hosts, names, bases, job["listen_host"].asString(),
            job["ca_file"].asString(), job["cert_file"].asString(), job["key_file"].asString(), job["job_id"].asString(), 0);
        NetIOMP<N> io2(party, hosts, names, bases, job["listen_host"].asString(),
            job["ca_file"].asString(), job["cert_file"].asString(), job["key_file"].asString(), job["job_id"].asString(), 1);
        NetIOMP<N> *ios[2] = {&io, &io2};
        BristolFormat circuit(gates.size()/4, N*1024+gates.size()/4, N*1024, 0, 1, gates.data());
        ThreadPool pool(2*N+2);
        const auto network_ns = nanos(network_start);
        auto bytes = [&]() { return io.count() + io2.count(); };
        if (benchmark) {
            for (auto* network : ios) {
                for (int peer = 1; peer <= N; ++peer) if (peer != party) {
                    for (auto* link : {network->ios[peer], network->ios2[peer]})
                        if (SSL_version(link->ssl) != TLS1_3_VERSION)
                            throw std::runtime_error("paired benchmark requires TLS 1.3");
                }
            }
            response << "READY " << network_ns << " " << bytes() << std::endl;
        }
        for (uint64_t index = 1; ; ++index) {
            // The benchmark reuses authenticated channels only. Each request
            // gets new MPC state and preprocessing before online inputs arrive.
            if (benchmark) {
                if (!std::getline(std::cin, line)) break;
                if (line != "PREPARE " + std::to_string(index))
                    throw std::runtime_error("unexpected preprocessing request");
            }
            const auto init_start = Clock::now();
            const auto init_bytes = bytes();
            CMPC<N> mpc(ios, &pool, party, &circuit);
            const auto init_ns = nanos(init_start);
            const auto before = bytes();
            const auto offline_start = Clock::now();
            mpc.function_independent();
            mpc.function_dependent();
            const auto offline_ns = nanos(offline_start);
            const auto after = bytes();
            if (benchmark) {
                response << "PREPARED " << index << std::endl;
                Json::Value input;
                if (!std::getline(std::cin, line) || line.size() > 1024 ||
                    !reader.parse(line, input) || input["index"].asUInt64() != index)
                    throw std::runtime_error("unexpected online request");
                bits = input_bits(input["shares"]);
            }
            const auto online_start = Clock::now();
            FlexIn<N> input(N*1024, party);
            FlexOut<N> output(1, party);
            for (int w = 0; w < N*1024; ++w) {
                int owner = w/1024+1;
                input.assign_party(w, owner);
                if (owner == party) input.assign_plaintext_bit(w, bits[w%1024]);
            }
            output.assign_party(0, 0);
            mpc.online(&input, &output);
            result["job_id"] = job["job_id"];
            result["accepted"] = output.get_plaintext_bit(0);
            const auto online_end = Clock::now();
            auto& metrics = result["metrics"];
            metrics["gates"] = Json::UInt64(gates.size() / 4);
            unsigned and_gates = 0;
            for (size_t i = 3; i < gates.size(); i += 4)
                if (gates[i] == AND_GATE) ++and_gates;
            metrics["and_gates"] = and_gates;
            metrics["network_ns"] = network_ns;
            metrics["init_ns"] = init_ns;
            metrics["init_bytes"] = Json::UInt64(before - init_bytes);
            metrics["offline_ns"] = offline_ns;
            metrics["offline_bytes"] = Json::UInt64(after - before);
            metrics["online_ns"] = Json::UInt64(std::chrono::duration_cast<std::chrono::nanoseconds>(
                online_end - online_start).count());
            metrics["online_bytes"] = Json::UInt64(bytes() - after);
            metrics["mpc_bytes"] = Json::UInt64(bytes());
            if (!benchmark) break;
            result["index"] = Json::UInt64(index);
            response << "PAPER_AUTH_RESULT " << Json::FastWriter().write(result) << std::flush;
        }
        std::cout.rdbuf(original);
        if (!benchmark) std::cout << "PAPER_AUTH_RESULT " << Json::FastWriter().write(result) << std::flush;
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "paper_auth MPC error: " << ex.what() << '\n';
        return 2;
    }
}
