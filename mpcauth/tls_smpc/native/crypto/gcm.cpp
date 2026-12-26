// SP 800-38D: 96-bit IV, full 128-bit tag. Encryption opens ciphertext/tag;
// decryption opens only tag validity and returns gated secret plaintext shares.
#include "gcm.h"
#include "aes128.h"
#include <set>
#include <openssl/sha.h>

namespace tlsaead {
namespace {
using tlscrypto::Bits;
using tlscrypto::BooleanBuilder;
void check(bool ok,const char* message){if(!ok)throw std::runtime_error(message);}
bool hex(const Json::Value& v,size_t n) {
    if(!v.isString()||v.asString().size()!=2*n)return false;
    for(char c:v.asString())if(!(c>='0'&&c<='9')&&!(c>='a'&&c<='f'))return false;return true;
}
Bits product(BooleanBuilder& b,const Bits& a,const Bits& h) {
    auto p=b.polynomial(a,h);
    for(int i=254;i>=128;--i)for(int d:{0,1,2,7})p[i-128+d]=b.x(p[i-128+d],p[i]);
    p.resize(128);return p;
}
Bits ghash(BooleanBuilder& b,const Bits& h,Bits aad,Bits ciphertext) {
    uint64_t a_bits=aad.size(),c_bits=ciphertext.size();
    while(aad.size()%128)aad.push_back(b.zero);
    while(ciphertext.size()%128)ciphertext.push_back(b.zero);
    aad.insert(aad.end(),ciphertext.begin(),ciphertext.end());
    for(uint64_t length:{a_bits,c_bits})for(int i=63;i>=0;--i)aad.push_back(((length>>i)&1)?b.one:b.zero);
    Bits state(128,b.zero);
    for(size_t i=0;i<aad.size();i+=128)state=product(b,b.xor_(state,Bits(aad.begin()+i,aad.begin()+i+128)),h);
    return state;
}
Bits counter(BooleanBuilder& b,const Bits& nonce,unsigned count) {
    Bits value=nonce;for(int i=31;i>=0;--i)value.push_back(((count>>i)&1)?b.one:b.zero);return value;
}
}

Circuit build(const Json::Value& op,int parties) {
    check(op.isObject(),"invalid AEAD operation");
    auto names=op.getMemberNames();
    std::set<std::string> expected={"protocol","session_id","sequence","key_id","mode","data_kind",
        "data_bytes","data_hex","nonce_hex","aad_hex","tag_hex"};
    const bool dynamic=op.isMember("online_public");
    if(dynamic){expected.insert("online_public");check(op["online_public"].isBool()&&op["online_public"].asBool(),"invalid online public policy");}
    check(std::set<std::string>(names.begin(),names.end())==expected,"invalid AEAD fields");
    check(parties>=2&&parties<=64,"AEAD participant count out of range");
    check(op["protocol"]==PROTOCOL&&hex(op["session_id"],32)&&hex(op["key_id"],32),"invalid AEAD binding");
    check(op["sequence"].isInt64()&&!op["sequence"].isBool()&&op["sequence"].asInt64()>=0,"invalid AEAD sequence");
    check(op["mode"].isString(),"invalid AEAD mode");
    std::string mode=op["mode"].asString();
    bool block=mode=="aes128-block",seal=mode=="gcm-encrypt",open=mode=="gcm-decrypt";
    check(block||seal||open,"unknown AEAD mode");
    check(op["data_bytes"].isInt()&&!op["data_bytes"].isBool()&&op["data_bytes"].asInt()>=0&&op["data_bytes"].asInt()<=512,"invalid AEAD length");
    int bytes=op["data_bytes"].asInt();
    bool secret=op["data_kind"]=="secret";
    check(secret||op["data_kind"]=="public","invalid AEAD visibility");
    check(secret?hex(op["data_hex"],0):hex(op["data_hex"],bytes),"invalid AEAD data");
    check(!open||!secret,"decryption ciphertext must be public");
    check(op["aad_hex"].isString()&&op["aad_hex"].asString().size()<=512&&
          hex(op["aad_hex"],op["aad_hex"].asString().size()/2),"invalid AAD");
    check(block?(bytes==16&&hex(op["nonce_hex"],0)&&hex(op["aad_hex"],0)&&hex(op["tag_hex"],0)):
                (hex(op["nonce_hex"],12)&&hex(op["tag_hex"],open?16:0)),"invalid nonce/tag/block parameters");
    int public_count=(secret?0:8*bytes)+4*(op["nonce_hex"].asString().size()+op["aad_hex"].asString().size()+op["tag_hex"].asString().size());
    int public_offset=128+(secret?8*bytes:0);
    BooleanBuilder b(parties,public_offset+(dynamic?public_count:0));
    int consistent=b.one;
    if(dynamic)for(int p=1;p<parties;++p)for(int i=0;i<public_count;++i)
        consistent=b.and_(consistent,b.inv(b.x(public_offset+i,p*b.c.local_bits+public_offset+i)));
    // Each party has its own copy of public inputs. Never trust a single relay
    // to choose different nonces/ciphertexts for different participants.
    auto public_value=[&](const std::string& value) {
        if(!dynamic)return b.public_hex(value);
        Bits result;for(size_t i=0;i<value.size()*4;++i)result.push_back(public_offset++);return result;
    };
    tlscrypto::AES128 aes(b,b.shared(0,128));
    Bits data=secret?b.shared(128,8*bytes):public_value(op["data_hex"].asString());
    Circuit result;result.mode=mode;result.input_check=dynamic;
    auto finish=[&](Bits bits) {
        if(dynamic) {
            for(auto& bit:bits)bit=b.and_(bit,consistent);
            bits.insert(bits.begin(),consistent);++result.public_bits;
        }
        b.output(bits);
    };
    if(block)finish(aes.encrypt(data));
    else {
        auto nonce=public_value(op["nonce_hex"].asString());
        auto aad=public_value(op["aad_hex"].asString());
        Bits transformed;
        for(size_t i=0;i<data.size();i+=128) {
            auto stream=aes.encrypt(counter(b,nonce,2+i/128));
            for(size_t j=0;j<128&&i+j<data.size();++j)transformed.push_back(b.x(data[i+j],stream[j]));
        }
        auto h=aes.encrypt(Bits(128,b.zero));
        auto tag=b.xor_(aes.encrypt(counter(b,nonce,1)),
            ghash(b,h,aad,seal?transformed:data));
        if(seal) {
            transformed.insert(transformed.end(),tag.begin(),tag.end());
            result.public_bits=transformed.size();finish(transformed);
        } else {
            auto supplied=public_value(op["tag_hex"].asString());
            int valid=b.one;
            for(int i=0;i<128;++i)valid=b.and_(valid,b.inv(b.x(tag[i],supplied[i])));
            Bits out{valid};
            // Even a participant bypassing the Python API can obtain only shares
            // of zero for invalid tags, never shares of unauthenticated plaintext.
            for(int bit:transformed)out.push_back(b.and_(bit,valid));
            result.public_bits=1;result.tag_check=true;finish(out);
        }
    }
    result.core=std::move(b.c);return result;
}
std::string Circuit::digest() const {
    std::string binding=std::string(PROTOCOL)+":"+mode+":"+std::to_string(public_bits)+":"+
        (tag_check?"1:":"0:")+(input_check?"dynamic:":"")+core.digest();
    unsigned char hash[32];SHA256(reinterpret_cast<const unsigned char*>(binding.data()),binding.size(),hash);
    const char* digits="0123456789abcdef";std::string out;
    for(auto byte:hash){out+=digits[byte>>4];out+=digits[byte&15];}return out;
}
Json::Value Circuit::description() const {
    auto v=core.description();v["protocol"]=PROTOCOL;v["mode"]=mode;v["circuit_digest"]=digest();
    v["output_bytes"]=(core.outputs-(tag_check?1:0)-(input_check?1:0))/8;
    if(input_check)v["input_check"]=true;
    v["public_bits"]=public_bits;v["tag_check"]=tag_check;return v;
}
}
