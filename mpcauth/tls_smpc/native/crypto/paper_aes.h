#pragma once
#include "aes128.h"
namespace tlscrypto {
inline Bits paper_product(BooleanBuilder& b,const Bits& a,const Bits& h) {
    auto p=b.polynomial(a,h);
    for(int i=254;i>=128;--i)for(int d:{0,1,2,7})p[i-128+d]=b.x(p[i-128+d],p[i]);
    p.resize(128);return p;
}
inline Circuit paper_aes(const Json::Value& op,int parties) {
    int kb=op["key_bytes"].asInt(),db=op["data_bytes"].asInt(),ob=op["output_bytes"].asInt();
    auto alg=op["algorithm"].asString();
    if(op["data_kind"]!="secret" || op["output"]!="xor-bytes/v1" || op["label_hex"]!="")
        throw std::runtime_error("paper AES requires late secret-share inputs");
    BooleanBuilder b(parties,8*(kb+db));
    auto key=b.shared(0,8*kb),data=b.shared(8*kb,8*db);
    if(alg=="paper-aes-precompute") {
        if(kb!=16||db!=1||ob!=256)throw std::runtime_error("invalid AES precompute dimensions");
        AES128 aes(b,key);auto out=aes.round_keys();auto h=aes.encrypt(Bits(128,b.zero)),power=h;
        for(int i=0;i<5;++i){out.insert(out.end(),power.begin(),power.end());if(i!=4)power=paper_product(b,power,h);}
        b.output(out);return std::move(b.c);
    }
    bool seal=alg=="paper-aes-seal",open=alg=="paper-aes-open";
    int size=db-12-(open?32:0);
    if((!seal&&!open)||kb!=176||size<1||size>48||ob!=size+16)
        throw std::runtime_error("invalid cached AES dimensions");
    AES128 aes(b,key,true);
    auto counter=[&](unsigned n){Bits v(data.begin(),data.begin()+96);for(int j=31;j>=0;--j)v.push_back((n>>j)&1?b.one:b.zero);return v;};
    auto mask=aes.encrypt(counter(1));Bits plain;
    for(int off=0;off<size;off+=16){auto stream=aes.encrypt(counter(2+off/16));
        for(int j=0;j<16&&off+j<size;++j)for(int bit=0;bit<8;++bit)
            plain.push_back(b.x(data[(12+off+j)*8+bit],stream[j*8+bit]));}
    if(seal) {plain.insert(plain.end(),mask.begin(),mask.end());b.output(plain);}
    else {
        int valid=b.one;
        for(int i=0;i<128;++i)valid=b.and_(valid,b.inv(b.x(b.x(mask[i],data[(12+size)*8+i]),data[(28+size)*8+i])));
        Bits out(128,b.zero);out.back()=valid;
        for(int bit:plain)out.push_back(b.and_(valid,bit));b.output(out);
    }
    return std::move(b.c);
}
}
