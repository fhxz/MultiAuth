// Boolean SHA-256: FIPS 180-4 §§4.1.2, 5, 6.2. HMAC: RFC 2104.
// TLS 1.2 PRF: RFC 5246 §5. All secret-dependent work becomes circuit gates.
#include "circuit.h"
#include "boolean.h"
#include "paper_aes.h"
#include <map>
#include "sms_auth/native/http.h"
#include <array>
#include <cstdint>
#include <set>
#include <stdexcept>
#include <openssl/sha.h>

namespace tlscrypto {
namespace {
using Bits = std::vector<int>;
using Word = std::array<int, 32>; // little-endian bit indices inside each word
using State = std::array<Word, 8>;
constexpr uint32_t IV[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
    0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
constexpr uint32_t K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
void check(bool ok, const char* message) { if (!ok) throw std::runtime_error(message); }
void keys(const Json::Value& v, std::set<std::string> expected) {
    check(v.isObject(), "crypto operation must be an object");
    auto names = v.getMemberNames();
    check(std::set<std::string>(names.begin(), names.end()) == expected, "invalid crypto operation fields");
}
int bounded(const Json::Value& v, int lo, int hi) {
    check(v.isInt() && !v.isBool() && v.asInt() >= lo && v.asInt() <= hi, "crypto length out of range");
    return v.asInt();
}
bool ishex(const Json::Value& v, size_t bytes) {
    if (!v.isString() || v.asString().size() != 2*bytes) return false;
    for (char c : v.asString()) if (!(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f')) return false;
    return true;
}
bool slot(const Json::Value& v) {
    if (!v.isString() || v.asString().empty() || v.asString().size() > 128) return false;
    for (char c : v.asString()) if (!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
        !(c >= '0' && c <= '9') && c != '.' && c != '-' && c != '_') return false;
    return true;
}

class Builder {
public:
    Circuit c;
    int next, zero, one;
    bool compact;
    Builder(int parties, int local_bits, bool optimize=false):compact(optimize) {
        c.parties = parties; c.local_bits = local_bits; c.inputs = parties*local_bits;
        next = c.inputs;
        zero = gate(0, 0, 1); one = gate(zero, 0, 2);
    }
    int gate(int a, int b, int type) {
        check(c.gates.size()/4 < 4000000, "crypto circuit exceeds gate budget");
        int out = next++; c.gates.insert(c.gates.end(), {a,b,out,type}); return out;
    }
    int inv(int a) { return a == zero ? one : a == one ? zero : gate(a,0,2); }
    int x(int a, int b) {
        if (a == b) return zero;
        if (a == zero) return b;
        if (b == zero) return a;
        if (a == one) return inv(b);
        if (b == one) return inv(a);
        return gate(a,b,1);
    }
    int and_(int a, int b) {
        if (a == zero || b == zero) return zero;
        if (a == one || a == b) return b;
        if (b == one) return a;
        return gate(a,b,0);
    }
    Word constant(uint32_t v) {
        Word r; for (int i=0;i<32;++i) r[i] = ((v>>i)&1) ? one : zero; return r;
    }
    Word xor_(const Word& a, const Word& b) {
        Word r; for (int i=0;i<32;++i) r[i]=x(a[i],b[i]); return r;
    }
    Word rotate(const Word& a, int shift) {
        Word r; for (int i=0;i<32;++i) r[i]=a[(i+shift)%32]; return r;
    }
    Word sigma(const Word& a, int s, int t, int u, bool small=false) {
        Word third;
        for(int i=0;i<32;++i) third[i]=small ? (i+u<32 ? a[i+u] : zero) : a[(i+u)%32];
        return xor_(xor_(rotate(a,s),rotate(a,t)),third);
    }
    Word add(const Word& a, const Word& b) {
        Word r; int carry=zero;
        for(int i=0;i<32;++i) {
            int ab=x(a[i],b[i]); r[i]=x(ab,carry);
            if(i<31) carry=compact ? x(a[i],and_(ab,x(a[i],carry)))
                                   : x(and_(a[i],b[i]),and_(ab,carry));
        }
        return r;
    }
    State initial() { State s; for(int i=0;i<8;++i) s[i]=constant(IV[i]); return s; }
    State compress(State state, const Bits& block) {
        check(block.size()==512, "SHA256 block length mismatch");
        std::array<Word,64> w;
        for(int t=0;t<16;++t) for(int b=0;b<32;++b) w[t][b]=block[t*32+31-b];
        for(int t=16;t<64;++t)
            w[t]=add(add(add(sigma(w[t-2],17,19,10,true),w[t-7]),sigma(w[t-15],7,18,3,true)),w[t-16]);
        auto work=state;
        for(int t=0;t<64;++t) {
            Word ch,maj;
            for(int b=0;b<32;++b) {
                ch[b]=x(work[6][b],and_(work[4][b],x(work[5][b],work[6][b])));
                maj[b]=compact ? x(work[0][b],and_(x(work[0][b],work[1][b]),x(work[0][b],work[2][b])))
                               : x(and_(work[0][b],work[1][b]),and_(work[2][b],x(work[0][b],work[1][b])));
            }
            Word t1=add(add(add(add(work[7],sigma(work[4],6,11,25)),ch),constant(K[t])),w[t]);
            Word t2=add(sigma(work[0],2,13,22),maj);
            work={add(t1,t2),work[0],work[1],work[2],add(work[3],t1),work[4],work[5],work[6]};
        }
        for(int i=0;i<8;++i) state[i]=add(state[i],work[i]);
        return state;
    }
    Bits finish(State state, Bits message, size_t prefix_bytes=0) {
        uint64_t length=8*prefix_bytes+message.size();
        message.push_back(one);
        while(message.size()%512!=448) message.push_back(zero);
        for(int b=63;b>=0;--b) message.push_back(((length>>b)&1) ? one : zero);
        for(size_t i=0;i<message.size();i+=512)
            state=compress(state,Bits(message.begin()+i,message.begin()+i+512));
        Bits out;
        for(auto word:state) for(int b=31;b>=0;--b) out.push_back(word[b]);
        return out;
    }
    Bits shared(int offset, int size) {
        Bits bits;
        for(int b=0;b<size;++b) {
            int wire=offset+b;
            for(int p=1;p<c.parties;++p) wire=x(wire,p*c.local_bits+offset+b);
            bits.push_back(wire);
        }
        return bits;
    }
    Bits public_bits(const std::string& hex) {
        Bits r; for(bool b:decode_bits(hex)) r.push_back(b ? one : zero); return r;
    }
    void output(const Bits& bits) {
        c.outputs=bits.size();
        // Bristol output wires must occupy the final contiguous wire range.
        for(int b:bits) gate(b,zero,1);
    }
};
Bits concat(Bits a,const Bits& b) { a.insert(a.end(),b.begin(),b.end());return a; }
}

std::vector<bool> decode_bits(const std::string& hex) {
    check(hex.size()%2==0, "invalid hex byte length");
    std::vector<bool> bits;
    for(char c:hex) {
        check((c>='0'&&c<='9')||(c>='a'&&c<='f'), "invalid lowercase hex");
        int value=c<='9'?c-'0':c-'a'+10;
        for(int b=3;b>=0;--b) bits.push_back((value>>b)&1);
    }
    return bits;
}
std::string encode_bits(const std::vector<bool>& bits) {
    check(bits.size()%8==0,"output is not byte aligned");
    std::string result; const char* digits="0123456789abcdef";
    for(size_t i=0;i<bits.size();i+=4) {
        int value=0;for(int b=0;b<4;++b)value=(value<<1)|bits[i+b];result+=digits[value];
    }
    return result;
}

Circuit build(const Json::Value& op,int parties) {
    keys(op,{"protocol","session_id","sequence","algorithm","key_slot","key_bytes",
        "data_kind","data_bytes","data_slot","data_hex","label_hex","output_bytes","output"});
    check(parties>=2 && parties<=64,"unsupported circuit participant count");
    check(op["protocol"]==PROTOCOL && ishex(op["session_id"],32),"invalid crypto protocol/session");
    int output_party=-1;
    if(op["output"]=="private-batch/v1") {
        check(op["algorithm"]=="hmac-sha256-private-batch","private batch requires HMAC batch");output_party=-2;
    } else if(op["output"]=="public-equality/v1") {
        check(op["algorithm"]=="bytes-equal-v1","public output requires equality");output_party=0;
    } else if(op["output"]!="xor-bytes/v1") {
        for(int i=1;i<=parties;++i)
            if(op["output"]=="private-party-"+std::to_string(i)+"/v1") output_party=i;
        check(output_party>0,"invalid private output recipient");
    }
    check(op["sequence"].isInt64() && !op["sequence"].isBool() && op["sequence"].asInt64()>=0,"invalid crypto sequence");
    bool batch=op["algorithm"]=="hmac-sha256-private-batch";
    bool prf=op["algorithm"]=="tls12-prf-sha256";
    bool suffix=op["algorithm"]=="sha256-public-prefix-suffix";
    bool paper=op["algorithm"]=="paper-tls13-handshake" || op["algorithm"]=="paper-tls13-application";
    bool paper_a=op["algorithm"]=="paper-aes-precompute" || op["algorithm"]=="paper-aes-seal" || op["algorithm"]=="paper-aes-open";
    bool format=op["algorithm"]=="sms-http-request-v1", equality=op["algorithm"]=="bytes-equal-v1";
    check(paper || paper_a || batch || prf || suffix || format || equality || op["algorithm"]=="hmac-sha256","unsupported crypto algorithm");
    int key_bytes=bounded(op["key_bytes"],1,equality?1024:256),data_bytes=bounded(op["data_bytes"],1,batch?4096:1024);
    int out_bytes=bounded(op["output_bytes"],1,paper||paper_a?256:batch?2048:format?1024:128);
    check(slot(op["key_slot"]),"invalid key slot");
    bool shared=op["data_kind"]=="secret";
    check(shared || op["data_kind"]=="public","invalid data kind");
    check(shared ? (slot(op["data_slot"]) && op["data_slot"]!=op["key_slot"] && op["data_hex"]=="")
                 : (op["data_slot"]=="" && ishex(op["data_hex"],data_bytes)),"invalid data descriptor");
    check(op["label_hex"].isString() && op["label_hex"].asString().size()<=256,"invalid label");
    auto label_bits=decode_bits(op["label_hex"].asString());
    for(size_t i=0;i<label_bits.size();i+=8) check(!label_bits[i],"PRF label must be ASCII");
    if(paper_a)return paper_aes(op,parties);
    if(format) {
        check(output_party== -1 && key_bytes==178 && !shared && out_bytes==data_bytes,"invalid SMS format layout");
        return smsformat::build(op,parties);
    }
    if(equality) {
        check(output_party<=0 && label_bits.empty() && key_bytes==data_bytes && out_bytes==16,"invalid equality layout");
        BooleanBuilder b(parties,8*(key_bytes+(shared?data_bytes:0)));
        auto left=b.shared(0,8*key_bytes),right=shared?b.shared(8*key_bytes,8*data_bytes):b.public_hex(op["data_hex"].asString());
        int valid=b.one;for(size_t i=0;i<left.size();++i)valid=b.and_(valid,b.inv(b.x(left[i],right[i])));
        Bits result(128,b.zero);result.back()=valid;b.c.output_party=output_party;b.output(result);return std::move(b.c);
    }
    check(paper || batch || prf || suffix || (label_bits.empty() && out_bytes==32),"HMAC requires 32-byte output and no label");
    // The one-AND carry/majority identities apply to every SHA-256 circuit,
    // including Finished and the private SMS response batch.
    Builder b(parties,8*(key_bytes+(shared?data_bytes:0)),true);
    b.c.output_party=output_party;
    Bits key=b.shared(0,8*key_bytes);
    Bits data=shared?b.shared(8*key_bytes,8*data_bytes):b.public_bits(op["data_hex"].asString());
    if(paper) {
        bool handshake=op["algorithm"]=="paper-tls13-handshake";
        check(output_party==-1 && shared && key_bytes==32 && data_bytes==32 && label_bits.empty()
            && out_bytes==(handshake?152:56),"invalid TLS13 KDF dimensions");
        auto constant=[&](const std::string& s){Bits out;for(unsigned char c:s)for(int j=7;j>=0;--j)out.push_back((c>>j)&1?b.one:b.zero);return out;};
        std::map<Bits,std::pair<State,State>> prefixes;
        auto hm=[&](Bits k,const Bits& m){
            auto it=prefixes.find(k);
            if(it==prefixes.end()) {
                Bits ipad,opad;k.resize(512,b.zero);
                for(int i=0;i<512;++i){ipad.push_back((0x36>>(7-i%8))&1?b.inv(k[i]):k[i]);opad.push_back((0x5c>>(7-i%8))&1?b.inv(k[i]):k[i]);}
                auto states=std::make_pair(b.compress(b.initial(),ipad),b.compress(b.initial(),opad));
                k.resize(256);it=prefixes.emplace(k,states).first;
            }
            return b.finish(it->second.second,b.finish(it->second.first,m,64),64);
        };
        auto expand=[&](const Bits& secret,const std::string& label,const Bits& context,int size){
            std::string full="tls13 "+label,info;info+=char(size>>8);info+=char(size);info+=char(full.size());info+=full;
            auto bytes=constant(info);bytes=concat(bytes,constant(std::string(1,char(context.size()/8))));
            bytes=concat(concat(bytes,context),constant(std::string(1,1)));
            auto out=hm(secret,bytes);out.resize(8*size);return out;
        };
        Bits zeros(256,b.zero),empty_hash=b.finish(b.initial(),{}),out;
        if(handshake) {
            auto early=hm(zeros,zeros),derived=expand(early,"derived",empty_hash,32),hs=hm(derived,key);
            auto client=expand(hs,"c hs traffic",data,32),server=expand(hs,"s hs traffic",data,32);
            auto master=hm(expand(hs,"derived",empty_hash,32),zeros);
            out=master;
            for(auto traffic:{client,server}){out=concat(out,expand(traffic,"key",{},16));out=concat(out,expand(traffic,"iv",{},12));}
            out=concat(out,expand(client,"finished",{},32));out=concat(out,expand(server,"finished",{},32));
        } else {
            auto client=expand(key,"c ap traffic",data,32),server=expand(key,"s ap traffic",data,32);
            for(auto traffic:{client,server}){out=concat(out,expand(traffic,"key",{},16));out=concat(out,expand(traffic,"iv",{},12));}
        }
        b.output(out);return std::move(b.c);
    }
    if(suffix) {
        check(key_bytes==1 && out_bytes==32,"invalid SHA256 suffix layout");
        std::string label;
        for(size_t i=0;i<label_bits.size();i+=8) {
            unsigned byte=0;for(int j=0;j<8;++j)byte=(byte<<1)|label_bits[i+j];label+=char(byte);
        }
        check(label.size()>=66 && label.size()<=71 && label[64]==':',"invalid SHA256 suffix label");
        check(ishex(Json::Value(label.substr(0,64)),32),"invalid SHA256 prefix state");
        std::string length=label.substr(65);
        for(char ch:length)check(ch>='0'&&ch<='9',"invalid SHA256 prefix length");
        check(length.size()==1 || length[0]!='0',"noncanonical SHA256 prefix length");
        size_t prefix=std::stoul(length);
        check(prefix<=524288 && prefix%64==0,"invalid SHA256 prefix block count");
        State state;
        for(int i=0;i<8;++i)state[i]=b.constant(std::stoul(label.substr(8*i,8),nullptr,16));
        b.output(b.finish(state,data,prefix));return std::move(b.c);
    }
    if(key.size()>512) key=b.finish(b.initial(),key);
    key.resize(512,b.zero);
    Bits ipad,opad;
    for(int i=0;i<512;++i) {
        ipad.push_back((0x36>>(7-i%8))&1 ? b.inv(key[i]):key[i]);
        opad.push_back((0x5c>>(7-i%8))&1 ? b.inv(key[i]):key[i]);
    }
    // Share prefix states within this one circuit; do not export intermediate secrets.
    State inner=b.compress(b.initial(),ipad),outer=b.compress(b.initial(),opad);
    auto hmac=[&](const Bits& message) { return b.finish(outer,b.finish(inner,message,64),64); };
    if(batch) {
        check(output_party==-2 && !shared && out_bytes==32*parties,"invalid HMAC batch output layout");
        std::string width;
        for(size_t i=0;i<label_bits.size();i+=8) {
            unsigned byte=0;for(int j=0;j<8;++j)byte=(byte<<1)|label_bits[i+j];width+=char(byte);
        }
        check(!width.empty()&&width.size()<=4&&width[0]!='0',"invalid HMAC batch width");
        for(char c:width)check(c>='0'&&c<='9',"invalid HMAC batch width");
        int bytes=std::stoi(width);
        check(bytes>=1 && data_bytes==bytes*parties,"HMAC batch input length mismatch");
        Bits out;
        for(int i=0;i<parties;++i) {
            auto digest=hmac(Bits(data.begin()+8*bytes*i,data.begin()+8*bytes*(i+1)));
            out.insert(out.end(),digest.begin(),digest.end());
        }
        b.output(out);return std::move(b.c);
    }

    Bits out;
    if(!prf) out=hmac(data);
    else {
        Bits seed=concat(b.public_bits(op["label_hex"].asString()),data),a=seed;
        while(out.size()<static_cast<size_t>(8*out_bytes)) {
            a=hmac(a); out=concat(out,hmac(concat(a,seed)));
        }
        out.resize(8*out_bytes);
    }
    b.output(out);return std::move(b.c);
}

std::string Circuit::digest() const {
    // Stable big-endian 32-bit serialization of layout and gate tuples.
    SHA256_CTX ctx; SHA256_Init(&ctx);
    std::string domain=std::string(PROTOCOL)+":circuit/v1";
    SHA256_Update(&ctx,domain.data(),domain.size());
    auto integer=[&](int value) {
        unsigned char bytes[4]; for(int i=0;i<4;++i)bytes[i]=(uint32_t(value)>>(24-8*i))&255;
        SHA256_Update(&ctx,bytes,4);
    };
    for(int v:{parties,inputs,local_bits,outputs})integer(v);
    if(output_party!=-1) { integer(-2); integer(output_party); }
    for(int v:gates)integer(v);
    unsigned char hash[32];SHA256_Final(hash,&ctx);
    std::string out;const char* h="0123456789abcdef";
    for(auto byte:hash){out+=h[byte>>4];out+=h[byte&15];}return out;
}
Json::Value Circuit::description() const {
    Json::Value v;v["protocol"]=PROTOCOL;v["party_count"]=parties;v["circuit_digest"]=digest();
    if(output_party!=-1)v["output_party"]=output_party;
    v["input_bits"]=inputs;v["output_bytes"]=outputs/8;v["gate_count"]=Json::UInt64(gates.size()/4);
    int ands=0;for(size_t i=3;i<gates.size();i+=4)ands+=gates[i]==0;
    v["and_count"]=ands;v["tls_session_available"]=false;return v;
}
}
