// TEST ONLY: evaluate the exact AEAD gates on public vectors. Not a runtime backend.
#include "tls_smpc/native/crypto/gcm.h"
#include <iostream>
#include <stdexcept>
#include <memory>
#include <openssl/evp.h>

std::vector<unsigned char> bytes(const std::string& hex) {
    auto bits=tlscrypto::decode_bits(hex);std::vector<unsigned char> out(bits.size()/8,0);
    for(size_t i=0;i<bits.size();++i)out[i/8]|=unsigned(bits[i])<<(7-i%8);return out;
}
std::string encode(const std::vector<unsigned char>& value) {
    const char* h="0123456789abcdef";std::string out;
    for(auto b:value){out+=h[b>>4];out+=h[b&15];}return out;
}
std::string reference(const Json::Value& input) {
    auto key=bytes(input["reference_key_hex"].asString()),plain=bytes(input["reference_plaintext_hex"].asString());
    const auto& op=input["operation"];
    bool block=op["mode"]=="aes128-block";
    auto nonce=bytes(op["nonce_hex"].asString()),aad=bytes(op["aad_hex"].asString());
    std::unique_ptr<EVP_CIPHER_CTX,decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(),EVP_CIPHER_CTX_free);
    if(key.size()!=16 || !ctx || EVP_EncryptInit_ex(ctx.get(),block?EVP_aes_128_ecb():EVP_aes_128_gcm(),
        nullptr,key.data(),block?nullptr:nonce.data())!=1)throw std::runtime_error("reference init");
    EVP_CIPHER_CTX_set_padding(ctx.get(),0);
    int n=0,total=0;
    std::vector<unsigned char> out(plain.size()+16);
    if(!block&&!aad.empty()&&EVP_EncryptUpdate(ctx.get(),nullptr,&n,aad.data(),aad.size())!=1)throw std::runtime_error("reference AAD");
    if(!plain.empty()) {
        if(EVP_EncryptUpdate(ctx.get(),out.data(),&n,plain.data(),plain.size())!=1)throw std::runtime_error("reference encrypt");
        total=n;
    }
    if(EVP_EncryptFinal_ex(ctx.get(),out.data()+total,&n)!=1)throw std::runtime_error("reference final");
    total+=n;
    if(!block) {
        if(EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_GCM_GET_TAG,16,out.data()+total)!=1)throw std::runtime_error("reference tag");
        total+=16;
    }
    out.resize(total);return encode(out);
}
int main() {
    try {
        Json::Value input;std::cin>>input;
        auto spec=tlsaead::build(input["operation"],input["parties"].asInt());
        const auto& c=spec.core;
        auto bits=tlscrypto::decode_bits(input["inputs_hex"].asString());
        if(bits.size()!=static_cast<size_t>(c.inputs))throw std::runtime_error("input length");
        bits.resize(c.inputs+c.gates.size()/4);
        for(size_t i=0;i<c.gates.size();i+=4) {
            int a=c.gates[i],b=c.gates[i+1],out=c.gates[i+2],type=c.gates[i+3];
            if(a>=out||(type!=2&&b>=out)||out!=int(c.inputs+i/4))throw std::runtime_error("invalid gates");
            bits[out]=type==0?(bits[a]&&bits[b]):type==1?(bits[a]!=bits[b]):!bits[a];
        }
        auto start=bits.end()-c.outputs;
        auto result=spec.description();
        if(spec.input_check){result["test_input_valid"]=bool(*start);++start;}
        if(spec.tag_check){result["test_tag_valid"]=bool(*start);++start;}
        result["test_output_hex"]=tlscrypto::encode_bits(std::vector<bool>(start,bits.end()));
        if(input.isMember("reference_key_hex"))result["test_reference_hex"]=reference(input);
        std::cout<<Json::FastWriter().write(result);return 0;
    } catch(const std::exception& error){std::cerr<<error.what()<<'\n';return 2;}
}
