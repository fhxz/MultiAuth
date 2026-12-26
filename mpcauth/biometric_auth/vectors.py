"""Experimental fixed-point encoding and N-of-N additive sharing over F_p.

This is a transport/storage profile, NOT an MP-SPDZ authenticated-share format.
No real biometric extraction or reconstruction is performed here. The separate
mpc module securely imports these ordinary shares into MASCOT for comparison.
"""

from decimal import Decimal, InvalidOperation, ROUND_HALF_EVEN, localcontext
import secrets

DIMENSION = 128
FRACTION_BITS = 16
SCALE = 1 << FRACTION_BITS
COMPONENT_BOUND = 8
MODULUS = (1 << 127) - 1
ELEMENT_BYTES = 16
PROFILE = {
    "schema": "bio-vector-encoding/v1",
    "dimension": DIMENSION,
    "fraction_bits": FRACTION_BITS,
    "rounding": "half_even",
    "component_bound": COMPONENT_BOUND,
    "modulus": str(MODULUS),
    "element_bytes": ELEMENT_BYTES,
    "byte_order": "big",
    "sharing": "additive_mod_prime",
}


def synthetic_face_encoding():
    """Create a flat 128-float fixture for the face_encodings(...)[0].tolist() interface."""
    rng = secrets.SystemRandom()
    values = [sign * rng.uniform(0.05, 0.25) for sign in (-1, 1) for _ in range(DIMENSION // 2)]
    rng.shuffle(values)
    return values


def synthetic_candidate(template, case):
    """Controlled per-coordinate perturbations for the default distance threshold."""
    offset = {"same": 0.0, "near": 0.025, "far": 0.125}[case]
    return [value + (offset if value >= 0 else -offset) for value in template]


def encode_vector(vector):
    if not isinstance(vector, list) or len(vector) != DIMENSION:
        raise ValueError("input must be a list of exactly 128 numeric components")
    encoded = []
    with localcontext() as context:
        context.prec = 60
        for index, value in enumerate(vector):
            if isinstance(value, bool) or not isinstance(value, (int, float, Decimal)):
                raise ValueError("component {} must be numeric (not text/bool)".format(index))
            try:
                value = Decimal(str(value))
                if not value.is_finite() or not -COMPONENT_BOUND < value < COMPONENT_BOUND:
                    raise ValueError("component {} must be finite and strictly between -8 and 8".format(index))
                quantized = int((value * SCALE).to_integral_value(rounding=ROUND_HALF_EVEN))
                if not -COMPONENT_BOUND*SCALE < quantized < COMPONENT_BOUND*SCALE:
                    raise ValueError("component {} rounds outside the encoding bound".format(index))
            except InvalidOperation as exc:
                raise ValueError("invalid numeric component {}".format(index)) from exc
            encoded.append(quantized % MODULUS)
    return encoded


def split_vector(encoded, server_count):
    if type(server_count) is not int or server_count < 2:
        raise ValueError("at least two servers are required")
    if len(encoded) != DIMENSION or any(type(x) is not int or not 0 <= x < MODULUS for x in encoded):
        raise ValueError("invalid encoded vector")
    shares = [[secrets.randbelow(MODULUS) for _ in range(DIMENSION)]
              for _ in range(server_count - 1)]
    shares.append([(encoded[j] - sum(share[j] for share in shares)) % MODULUS
                   for j in range(DIMENSION)])
    return shares


def pack_share(share):
    if len(share) != DIMENSION or any(type(x) is not int or not 0 <= x < MODULUS for x in share):
        raise ValueError("invalid arithmetic share vector")
    return b"".join(value.to_bytes(ELEMENT_BYTES, "big") for value in share)


def unpack_share(raw):
    if len(raw) != DIMENSION * ELEMENT_BYTES:
        raise ValueError("share must encode 128 field elements (2048 bytes)")
    values = [int.from_bytes(raw[i:i+ELEMENT_BYTES], "big")
              for i in range(0, len(raw), ELEMENT_BYTES)]
    if any(value >= MODULUS for value in values):
        raise ValueError("share contains a non-canonical field element")
    return values
