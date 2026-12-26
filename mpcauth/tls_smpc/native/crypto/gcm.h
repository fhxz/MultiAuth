#pragma once
#include "circuit.h"

namespace tlsaead {
constexpr const char* PROTOCOL="tls-smpc-aead/v1";
struct Circuit {
    tlscrypto::Circuit core;
    std::string mode;
    int public_bits=0;
    bool tag_check=false;
    bool input_check=false;
    std::string digest() const;
    Json::Value description() const;
};
Circuit build(const Json::Value& operation,int parties);
}
