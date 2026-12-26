// TEST ONLY: evaluates the exact generated gates on public test vectors.
// Not linked into the participant binaries and has no network or runtime backend.
#include "tls_smpc/native/crypto/circuit.h"
#include <iostream>
#include <memory>
#include <stdexcept>

int main() {
    try {
        Json::Value input; std::cin >> input;
        auto c=tlscrypto::build(input["operation"],input["parties"].asInt());
        auto bits=tlscrypto::decode_bits(input["inputs_hex"].asString());
        if(bits.size()!=static_cast<size_t>(c.inputs))throw std::runtime_error("input length");
        bits.resize(c.inputs+c.gates.size()/4);
        for(size_t i=0;i<c.gates.size();i+=4) {
            int a=c.gates[i],b=c.gates[i+1],out=c.gates[i+2],type=c.gates[i+3];
            if(a>=out || (type!=2 && b>=out) || out!=int(c.inputs+i/4))throw std::runtime_error("invalid gate topology");
            bits[out]=type==0 ? (bits[a]&&bits[b]) : type==1 ? (bits[a]!=bits[b]) : !bits[a];
        }
        Json::Value result=c.description();
        result["test_only_plaintext_hex"]=tlscrypto::encode_bits(std::vector<bool>(bits.end()-c.outputs,bits.end()));
        std::cout<<Json::FastWriter().write(result);
        return 0;
    } catch(const std::exception& error) { std::cerr<<error.what()<<'\n';return 2; }
}
