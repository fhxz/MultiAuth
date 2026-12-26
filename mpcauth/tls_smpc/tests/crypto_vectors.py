"""PUBLIC test vectors and TEST ONLY reconstruction/reference helpers.

RFC 4231 §4 (https://www.rfc-editor.org/rfc/rfc4231.html).
TLS PRF vector: OpenSSL test/recipes/30-test_evp_data/evpkdf_tls12_prf.txt,
the first SHA256/NIST master-secret case (Apache-2.0 OpenSSL test data).
https://github.com/openssl/openssl/blob/master/test/recipes/30-test_evp_data/evpkdf_tls12_prf.txt
"""

import hmac
import secrets

HMAC_VECTORS = [
    (b"\x0b"*20, b"Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
    (b"Jefe", b"what do ya want for nothing?", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
    (b"\xaa"*20, b"\xdd"*50, "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
    (bytes(range(1,26)), b"\xcd"*50, "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
    (b"\xaa"*131, b"Test Using Larger Than Block-Size Key - Hash Key First",
     "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
    (b"\xaa"*131, b"This is a test using a larger than block-size key and a larger than block-size data. "
     b"The key needs to be hashed before being used by the HMAC algorithm.",
     "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"),
]
PRF_KEY = bytes.fromhex("f8938ecc9edebc5030c0c6a441e213cd24e6f770a50dda07876f8d55da062bcadb386b411fd4fe4313a604fce6c17fbc")
PRF_SEED = bytes.fromhex("36c129d01a3200894b9179faac589d9835d58775f9b5ea3587cb8fd0364cae8c"
                         "f6c9575ed7ddd73e1f7d16eca115415812a43c2b747daaaae043abfb50053fce")
PRF_LABEL = b"master secret"
PRF_EXPECTED = bytes.fromhex("202c88c00f84a17a20027079604787461176455539e705be730890602c289a5001e34eeb3a043e5d52a65e66125188bf")


def xor_test_shares(shares):
    """Only the test harness may collect all shares of PUBLIC synthetic vectors."""
    output = bytearray(len(shares[0]))
    for share in shares:
        if len(share) != len(output):
            raise ValueError("test share lengths differ")
        for i, byte in enumerate(share):
            output[i] ^= byte
    return bytes(output)


def split_test_value(value, count):
    shares = [secrets.token_bytes(len(value)) for _ in range(count-1)]
    return shares + [xor_test_shares([value]+shares)]


def reference_prf(key, label, seed, length):
    """TEST ONLY stdlib oracle, never called by a participant backend."""
    seed = label+seed
    a, output = seed, b""
    while len(output) < length:
        a = hmac.digest(key, a, "sha256")
        output += hmac.digest(key, a+seed, "sha256")
    return output[:length]
