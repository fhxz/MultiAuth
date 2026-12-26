// Test-only exhaustive small circuits. Never linked into participant binaries.
#include "tls_smpc/native/crypto/aes_sbox.h"
#include "sms_auth/native/http.h"
#include <iostream>
#include <stdexcept>

std::vector<bool> evaluate(const tlscrypto::Circuit& c, unsigned value, bool lsb) {
    std::vector<bool> bits(c.inputs+c.gates.size()/4,false);
    for(int i=0;i<8;++i)bits[i]=(value>>(lsb?i:7-i))&1;
    for(size_t i=0;i<c.gates.size();i+=4) {
        int a=c.gates[i],b=c.gates[i+1],out=c.gates[i+2],type=c.gates[i+3];
        bits[out]=type==0?(bits[a]&&bits[b]):type==1?(bits[a]!=bits[b]):!bits[a];
    }
    return std::vector<bool>(bits.end()-c.outputs,bits.end());
}
unsigned mul(unsigned a,unsigned b) {
    unsigned out=0;
    for(int i=0;i<8;++i){if(b&1)out^=a;b>>=1;a=(a<<1)^((a&128)?0x11b:0);}
    return out;
}
unsigned reference(unsigned value) {
    unsigned inverse=1;
    for(int i=0;i<254;++i)inverse=mul(inverse,value);
    unsigned out=inverse;
    for(int i=1;i<=4;++i)out^=((inverse<<i)|(inverse>>(8-i)))&255;
    return out^0x63;
}
int main() {
    tlscrypto::BooleanBuilder b(2,8);
    b.output(tlscrypto::aes_sbox(b,b.shared(0,8)));
    int ands=0;for(size_t i=3;i<b.c.gates.size();i+=4)ands+=b.c.gates[i]==0;
    if(ands!=32)throw std::runtime_error("S-box AND budget regression");
    for(unsigned value=0;value<256;++value) {
        auto bits=evaluate(b.c,value,true);unsigned out=0;
        for(int i=0;i<8;++i)out|=unsigned(bits[i])<<i;
        if(out!=reference(value))throw std::runtime_error("S-box mismatch");
    }
    for(int bound=0;bound<=256;++bound) {
        tlscrypto::BooleanBuilder c(2,8);
        c.output({smsformat::less(c,c.shared(0,8),bound)});
        for(unsigned value=0;value<256;++value)
            if(evaluate(c.c,value,false)[0]!=(value<unsigned(bound)))throw std::runtime_error("byte comparator mismatch");
    }
    std::cout<<"256 S-box vectors; 65792 byte comparisons; S-box 32 AND gates: OK\n";
}
