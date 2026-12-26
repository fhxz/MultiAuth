"""Public FIPS 197 and standard GCM test vectors. TEST DATA ONLY.

AES: https://csrc.nist.gov/pubs/fips/197/final
GCM algorithm: https://csrc.nist.gov/pubs/sp/800/38/d/final
Vectors are also checked against OpenSSL EVP in the standalone test evaluator.
"""

AES_KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
AES_PLAIN = bytes.fromhex("00112233445566778899aabbccddeeff")
AES_EXPECTED = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")

# key, nonce, plaintext, AAD, ciphertext, tag
GCM_VECTORS = [
    (bytes(16), bytes(12), b"", b"", b"", bytes.fromhex("58e2fccefa7e3061367f1d57a4e7455a")),
    (bytes(16), bytes(12), bytes(16), b"", bytes.fromhex("0388dace60b6a392f328c2b971b2fe78"),
     bytes.fromhex("ab6e47d42cec13bdf53a67b21257bddf")),
    (bytes.fromhex("feffe9928665731c6d6a8f9467308308"), bytes.fromhex("cafebabefacedbaddecaf888"),
     bytes.fromhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                   "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"),
     bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2"),
     bytes.fromhex("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
                   "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"),
     bytes.fromhex("5bc94fbc3221a5db94fae95ae7121a47")),
]
