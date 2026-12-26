#pragma once
#include "json/json.h"
#include <string>
#include <vector>
#include <functional>
#include "crypto/circuit.h"
#include "crypto/gcm.h"

constexpr int TLS_SMPC_N = TLS_SMPC_PARTIES;
constexpr int SMOKE_BITS = 128;
constexpr const char* NATIVE_PROTOCOL = "tls-smpc-native-smoke/v1";
template<int> class NetIOMP;
std::vector<int> smoke_gates();
std::string sha256_hex(const std::string& value);
std::string smoke_digest();
bool smoke_compute(NetIOMP<TLS_SMPC_N>* ios[2], int party, const std::vector<bool>& local);
bool run_native_transport(int party, const Json::Value& cluster, const Json::Value& plan,
                          const Json::Value& local, const std::string& job,
                          const std::vector<bool>& shares);
std::string crypto_compute(NetIOMP<TLS_SMPC_N>* ios[2], int party,
                           const tlscrypto::Circuit& circuit, const std::vector<bool>& local,
                           const std::function<std::vector<bool>()>& supply = {});
std::string run_crypto_transport(int party, const Json::Value& cluster, const Json::Value& plan,
                                const Json::Value& local, const std::string& job,
                                const tlscrypto::Circuit& circuit, const std::vector<bool>& shares,
                                const std::function<std::vector<bool>()>& supply = {});
Json::Value aead_compute(NetIOMP<TLS_SMPC_N>* ios[2], int party,
                         const tlsaead::Circuit& circuit, const std::vector<bool>& local,
                         const std::function<std::vector<bool>()>& supply = {});
Json::Value run_aead_transport(int party, const Json::Value& cluster, const Json::Value& plan,
                              const Json::Value& local, const std::string& job,
                              const tlsaead::Circuit& circuit, const std::vector<bool>& shares,
                              const std::function<std::vector<bool>()>& supply = {});

void initialize_native_runtime(int party, const Json::Value& cluster, const Json::Value& plan,
                               const Json::Value& local, const std::string& epoch);
bool native_runtime_active();
