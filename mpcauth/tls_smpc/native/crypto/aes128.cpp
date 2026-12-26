// FIPS 197 AES-128, including the key schedule. Secret-dependent operations
// become Boolean gates; no lookup indexed by secret values or cleartext AES calls.
#include "aes128.h"
#include "aes_sbox.h"

namespace tlscrypto {
AES128::Byte AES128::substitute(const Byte& a) { return aes_sbox(b,a); }
AES128::Byte AES128::xtime(const Byte& a) {
    Byte out(8,b.zero);
    for(int i=1;i<8;++i)out[i]=a[i-1];
    for(int i:{0,1,3,4})out[i]=b.x(out[i],a[7]);return out;
}
AES128::AES128(BooleanBuilder& builder,const Bits& key):b(builder) {
    if(key.size()!=128)throw std::runtime_error("AES128 key length mismatch");
    for(int i=0;i<16;++i)for(int j=7;j>=0;--j)expanded[i].push_back(key[8*i+j]);
    int rcon=1;
    for(int i=16;i<176;i+=4) {
        std::array<Byte,4> temp={expanded[i-4],expanded[i-3],expanded[i-2],expanded[i-1]};
        if(i%16==0) {
            auto first=temp[0];for(int j=0;j<3;++j)temp[j]=substitute(temp[j+1]);temp[3]=substitute(first);
            for(int j=0;j<8;++j)if((rcon>>j)&1)temp[0][j]=b.inv(temp[0][j]);
            rcon=((rcon<<1)^((rcon&0x80)?0x11b:0))&255;
        }
        for(int j=0;j<4;++j)expanded[i+j]=b.xor_(expanded[i+j-16],temp[j]);
    }
}
Bits AES128::encrypt(const Bits& block) {
    if(block.size()!=128)throw std::runtime_error("AES128 block length mismatch");
    std::array<Byte,16> state;
    for(int i=0;i<16;++i) {
        for(int j=7;j>=0;--j)state[i].push_back(block[8*i+j]);
        state[i]=b.xor_(state[i],expanded[i]);
    }
    for(int round=1;round<=10;++round) {
        for(auto& byte:state)byte=substitute(byte);
        auto old=state;
        for(int row=0;row<4;++row)for(int col=0;col<4;++col)state[4*col+row]=old[4*((col+row)%4)+row];
        if(round!=10)for(int col=0;col<4;++col) {
            auto a=state[4*col],c=state[4*col+1],d=state[4*col+2],e=state[4*col+3];
            auto sum=b.xor_(b.xor_(a,c),b.xor_(d,e));
            state[4*col]=b.xor_(b.xor_(a,sum),xtime(b.xor_(a,c)));
            state[4*col+1]=b.xor_(b.xor_(c,sum),xtime(b.xor_(c,d)));
            state[4*col+2]=b.xor_(b.xor_(d,sum),xtime(b.xor_(d,e)));
            state[4*col+3]=b.xor_(b.xor_(e,sum),xtime(b.xor_(e,a)));
        }
        for(int i=0;i<16;++i)state[i]=b.xor_(state[i],expanded[16*round+i]);
    }
    Bits out;for(auto byte:state)for(int j=7;j>=0;--j)out.push_back(byte[j]);return out;
}
AES128::AES128(BooleanBuilder& builder,const Bits& keys,bool cached):b(builder) {
    if(!cached || keys.size()!=176*8)throw std::runtime_error("invalid cached AES round keys");
    for(int i=0;i<176;++i)for(int j=7;j>=0;--j)expanded[i].push_back(keys[8*i+j]);
}
Bits AES128::round_keys() const {
    Bits out;for(auto byte:expanded)for(int j=7;j>=0;--j)out.push_back(byte[j]);return out;
}
}
