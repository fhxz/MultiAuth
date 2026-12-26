#pragma once
#include "circuit.h"
#include <stdexcept>

namespace tlscrypto {
using Bits = std::vector<int>; // byte strings: MSB first; polynomial callers choose coefficient order
class BooleanBuilder {
public:
    Circuit c;
    int next, zero, one;
    BooleanBuilder(int parties, int local_bits) {
        c.parties=parties;c.local_bits=local_bits;c.inputs=parties*local_bits;next=c.inputs;
        zero=gate(0,0,1);one=gate(zero,0,2);
    }
    int gate(int a,int b,int type) {
        if(c.gates.size()/4>=8000000)throw std::runtime_error("AEAD circuit gate budget exceeded");
        int out=next++;c.gates.insert(c.gates.end(),{a,b,out,type});return out;
    }
    int inv(int a) { return a==zero?one:a==one?zero:gate(a,0,2); }
    int x(int a,int b) {
        if(a==b)return zero;if(a==zero)return b;if(b==zero)return a;
        if(a==one)return inv(b);if(b==one)return inv(a);return gate(a,b,1);
    }
    int and_(int a,int b) {
        if(a==zero||b==zero)return zero;if(a==one||a==b)return b;if(b==one)return a;return gate(a,b,0);
    }
    Bits xor_(const Bits& a,const Bits& b) {
        if(a.size()!=b.size())throw std::runtime_error("bit vector length mismatch");
        Bits out;for(size_t i=0;i<a.size();++i)out.push_back(x(a[i],b[i]));return out;
    }
    Bits shared(int offset,int size) {
        Bits out;
        for(int i=0;i<size;++i){int v=offset+i;for(int p=1;p<c.parties;++p)v=x(v,p*c.local_bits+offset+i);out.push_back(v);}
        return out;
    }
    Bits public_hex(const std::string& hex) {
        Bits out;for(bool b:decode_bits(hex))out.push_back(b?one:zero);return out;
    }
    // Carryless polynomial multiplication, low-degree coefficient first.
    // Karatsuba reduces AND gates from n^2 to 3^log2(n).
    Bits polynomial(const Bits& a,const Bits& b) {
        size_t n=a.size();
        if(n!=b.size()||n==0||(n&(n-1)))throw std::runtime_error("invalid polynomial width");
        if(n==1)return Bits{and_(a[0],b[0])};
        size_t h=n/2;
        Bits a0(a.begin(),a.begin()+h),a1(a.begin()+h,a.end());
        Bits b0(b.begin(),b.begin()+h),b1(b.begin()+h,b.end());
        Bits low=polynomial(a0,b0),high=polynomial(a1,b1);
        Bits middle=xor_(xor_(polynomial(xor_(a0,a1),xor_(b0,b1)),low),high);
        Bits out(2*n-1,zero);
        for(size_t i=0;i<n-1;++i){out[i]=x(out[i],low[i]);out[i+h]=x(out[i+h],middle[i]);out[i+n]=x(out[i+n],high[i]);}
        return out;
    }
    void output(const Bits& bits) {
        c.outputs=bits.size();for(int bit:bits)gate(bit,zero,1);
    }
};
}
