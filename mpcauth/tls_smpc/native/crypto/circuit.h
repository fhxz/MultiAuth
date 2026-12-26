#pragma once
#include "json/json.h"
#include <string>
#include <vector>

namespace tlscrypto {
constexpr const char* PROTOCOL = "tls-smpc-crypto/v1";
// AND=0, XOR=1, NOT=2, matching BristolFormat without importing EMP headers.
struct Circuit {
    int parties = 0, inputs = 0, local_bits = 0, outputs = 0;
    int output_party = -1; // -1: local XOR shares; positive: recipient-only plaintext
    std::vector<int> gates;
    std::string digest() const;
    Json::Value description() const;
};
Circuit build(const Json::Value& operation, int parties);
std::vector<bool> decode_bits(const std::string& hex);
std::string encode_bits(const std::vector<bool>& bits);
}
