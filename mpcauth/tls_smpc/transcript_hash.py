"""SHA-256 public-prefix compression; secret suffixes are hashed only in MPC."""

import struct

from .contracts import LocalShare
from .crypto import CryptoRequest, SHA256_SUFFIX
from .errors import ContractError

IV = (0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19)
K = tuple(int(x, 16) for x in """
428a2f98 71374491 b5c0fbcf e9b5dba5 3956c25b 59f111f1 923f82a4 ab1c5ed5
d807aa98 12835b01 243185be 550c7dc3 72be5d74 80deb1fe 9bdc06a7 c19bf174
e49b69c1 efbe4786 0fc19dc6 240ca1cc 2de92c6f 4a7484aa 5cb0a9dc 76f988da
983e5152 a831c66d b00327c8 bf597fc7 c6e00bf3 d5a79147 06ca6351 14292967
27b70a85 2e1b2138 4d2c6dfc 53380d13 650a7354 766a0abb 81c2c92e 92722c85
a2bfe8a1 a81a664b c24b8b70 c76c51a3 d192e819 d6990624 f40e3585 106aa070
19a4c116 1e376c08 2748774c 34b0bcb5 391c0cb3 4ed8aa4a 5b9cca4f 682e6ff3
748f82ee 78a5636f 84c87814 8cc70208 90befffa a4506ceb bef9a3f7 c67178f2
""".split())
MASK = 0xffffffff


def rotate(x, n):
    return ((x >> n) | (x << (32-n))) & MASK


def public_prefix(data):
    if type(data) is not bytes or len(data) > 524288:
        raise ContractError("invalid public transcript")
    state = IV
    length = len(data)//64*64
    for offset in range(0, length, 64):
        words = list(struct.unpack(">16I", data[offset:offset+64]))
        for i in range(16, 64):
            x, y = words[i-15], words[i-2]
            words.append((words[i-16] + (rotate(x, 7)^rotate(x, 18)^(x>>3)) + words[i-7]
                          + (rotate(y, 17)^rotate(y, 19)^(y>>10))) & MASK)
        a, b, c, d, e, f, g, h = state
        for k, word in zip(K, words):
            t1 = (h + (rotate(e, 6)^rotate(e, 11)^rotate(e, 25)) + ((e&f)^((~e)&g)) + k + word) & MASK
            t2 = ((rotate(a, 2)^rotate(a, 13)^rotate(a, 22)) + ((a&b)^(a&c)^(b&c))) & MASK
            a, b, c, d, e, f, g, h = (t1+t2)&MASK, a, b, c, (d+t1)&MASK, e, f, g
        state = tuple((x+y)&MASK for x, y in zip(state, (a,b,c,d,e,f,g,h)))
    return struct.pack(">8I", *state), length, data[length:]


def suffix_request(session, participant_id, sequence, prefix, suffix_share):
    """Public transcript through CKE, then this node's secret Finished message."""
    if type(suffix_share) is not bytes or not suffix_share:
        raise ContractError("expected nonempty secret suffix share")
    state, length, tail = public_prefix(prefix)
    if session.cluster.participant(participant_id).index != 1:
        tail = bytes(len(tail))
    return CryptoRequest(session.session_id, participant_id, sequence, SHA256_SUFFIX,
        LocalShare("sha256-unused", b"\0"), LocalShare("finished-transcript-tail", tail+suffix_share),
        state.hex().encode()+b":"+str(length).encode(), 32)
