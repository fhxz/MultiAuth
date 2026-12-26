#pragma once
#include "boolean.h"
#include <array>

namespace tlscrypto {
class AES128 {
    BooleanBuilder& b;
    using Byte = Bits; // AES field coefficients: least significant bit first
    std::array<Byte,176> expanded;
    Byte substitute(const Byte& a);
    Byte xtime(const Byte& a);
public:
    AES128(BooleanBuilder& builder,const Bits& key);
    AES128(BooleanBuilder& builder,const Bits& round_keys,bool cached);
    Bits round_keys() const;
    Bits encrypt(const Bits& block);
};
}
