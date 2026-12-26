#pragma once
// SMS-specific fixed-width ASCII formatting, reusing the common Boolean circuit.
#include "tls_smpc/native/crypto/boolean.h"
#include <algorithm>
#include <sstream>
#include <utility>

namespace smsformat {
using tlscrypto::Bits;
using tlscrypto::BooleanBuilder;
inline Bits constant(BooleanBuilder& b, unsigned v) {
    Bits r; for(int i=7;i>=0;--i)r.push_back((v>>i)&1?b.one:b.zero); return r;
}
inline int equal(BooleanBuilder& b,const Bits& x,unsigned v) {
    auto y=constant(b,v);int r=b.one;for(int i=0;i<8;++i)r=b.and_(r,b.inv(b.x(x[i],y[i])));return r;
}
inline int or_(BooleanBuilder& b,int x,int y) {return b.x(b.x(x,y),b.and_(x,y));}
// Compare with a public bound in O(8) gates, instead of enumerating every
// possible byte/length. This preserves validation of secret lengths/padding.
inline int less(BooleanBuilder& b,const Bits& x,int bound) {
    if(bound<=0)return b.zero;
    if(bound>=256)return b.one;
    int result=b.zero;
    for(int i=7;i>=0;--i) {
        int bit=b.inv(x[i]);
        result=(bound&(1<<(7-i)))?or_(b,bit,result):b.and_(bit,result);
    }
    return result;
}
inline int range(BooleanBuilder& b,const Bits& x,int lo,int hi) {
    return b.and_(b.inv(less(b,x,lo)),less(b,x,hi+1));
}
inline Bits select(BooleanBuilder& b,int condition,const Bits& yes,const Bits& no) {
    Bits r;for(int i=0;i<8;++i)r.push_back(b.x(no[i],b.and_(condition,b.x(yes[i],no[i]))));return r;
}
inline Bits byte(const Bits& bits,int index) {return Bits(bits.begin()+8*index,bits.begin()+8*(index+1));}
inline void put(Bits& out,int offset,const Bits& value) {std::copy(value.begin(),value.end(),out.begin()+offset*8);}

inline tlscrypto::Circuit build(const Json::Value& op,int parties) {
    BooleanBuilder b(parties,178*8);
    auto secret=b.shared(0,178*8);
    auto out=b.public_hex(op["data_hex"].asString());
    auto label=tlscrypto::decode_bits(op["label_hex"].asString());
    std::string text;for(size_t j=0;j<label.size();j+=8){int v=0;for(int k=0;k<8;++k)v=2*v+label[j+k];text+=char(v);}
    int api,phone,challenge;char c1,c2;std::istringstream input(text);
    if(!(input>>api>>c1>>phone>>c2>>challenge) || input.peek()!=EOF || c1!=':' || c2!=':'
        || api<0 || phone<api+137 || challenge<phone+17 || challenge+64>int(out.size()/8))
        throw std::runtime_error("invalid SMS field offsets");
    auto raw=tlscrypto::decode_bits(op["data_hex"].asString());
    for(auto field:std::vector<std::pair<int,int>>{{api,137},{phone,17},{challenge,64}})
        for(int i=field.first;i<field.first+field.second;++i)
            for(int bit=0;bit<8;++bit)if(raw[8*i+bit]!=bool((63>>(7-bit))&1))throw std::runtime_error("invalid SMS placeholder");
    auto phone_len=byte(secret,0),api_len=byte(secret,17);
    int valid=b.and_(range(b,phone_len,8,16),range(b,api_len,32,128));
    // Validate secret content and padding. Only ASCII permitted by provisioning is accepted.
    for(int i=0;i<16;++i) {
        int used=range(b,phone_len,i+1,16);
        int ok=i==0?equal(b,byte(secret,i+1),'+'):range(b,byte(secret,i+1),i==1?'1':'0','9');
        int padding=equal(b,byte(secret,i+1),0);
        valid=b.and_(valid,or_(b,b.and_(used,ok),b.and_(b.inv(used),padding)));
    }
    for(int i=0;i<128;++i) {
        int used=range(b,api_len,i+1,128);auto value=byte(secret,18+i);
        int ok=or_(b,or_(b,range(b,value,'a','z'),range(b,value,'A','Z')),
            or_(b,range(b,value,'0','9'),or_(b,equal(b,value,'_'),equal(b,value,'-'))));
        valid=b.and_(valid,or_(b,b.and_(used,ok),b.and_(b.inv(used),equal(b,value,0))));
    }
    // Insert an entire CRLF + padding header at the SECRET key length. Wire length stays fixed.
    std::string suffix="\r\nX-Pad: ";
    for(int i=0;i<137;++i) {
        auto value=constant(b,' ');
        if(i<128)value=select(b,range(b,api_len,i+1,128),byte(secret,18+i),value);
        for(int j=0;j<int(suffix.size());++j)if(i>=j && i-j<=128)
            value=select(b,equal(b,api_len,i-j),constant(b,suffix[j]),value);
        // Invalid inputs yield a bounded invalid bearer token, with no injected bytes.
        put(out,api+i,select(b,valid,value,constant(b,'!')));
    }
    for(int i=0;i<17;++i) {
        auto value=constant(b,' ');
        if(i<16)value=select(b,range(b,phone_len,i+1,16),byte(secret,i+1),value);
        value=select(b,equal(b,phone_len,i),constant(b,'"'),value);
        put(out,phone+i,select(b,valid,value,constant(b,'!')));
    }
    const char* hex="0123456789abcdef";
    for(int i=0;i<64;++i) {
        Bits nibble(4,b.zero);nibble.insert(nibble.end(),secret.begin()+146*8+i*4,secret.begin()+146*8+(i+1)*4);
        auto value=constant(b,0);
        for(int j=0;j<16;++j)value=select(b,equal(b,nibble,j),constant(b,hex[j]),value);
        put(out,challenge+i,select(b,valid,value,constant(b,'!')));
    }
    b.output(out);return std::move(b.c);
}
}
