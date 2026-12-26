"""Versioned comparison contract, separate from the distribution protocol."""

from decimal import Decimal, InvalidOperation
from fractions import Fraction
import hashlib
import json

from .protocol import PACKAGE, address, load_json, validate_cluster
from .vectors import DIMENSION, FRACTION_BITS, SCALE, COMPONENT_BOUND, MODULUS

DEFAULT_POLICY = PACKAGE / 'config/mpc.json'
MAX_DISTANCE = 4 * DIMENSION * (COMPONENT_BOUND * SCALE) ** 2


def canonical_digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                    allow_nan=False).encode()).hexdigest()


def validate_policy(policy):
    fixed = dict(schema='bio-mpc-policy/v1', dimension=DIMENSION,
                 fraction_bits=FRACTION_BITS, component_bound=COMPONENT_BOUND,
                 modulus=str(MODULUS), rounding='half_even',
                 comparison='squared_distance_strict_lt', backend='mascot',
                 backend_version='0.4.3', statistical_security=40)
    if isinstance(policy, dict) and 'input_validation' in policy:
        fixed['input_validation'] = 'trusted-client'
    if not isinstance(policy, dict) or set(policy) != set(fixed) | {'distance_threshold'}:
        raise ValueError('unsupported MPC policy fields')
    if any(type(policy[k]) is not type(v) or policy[k] != v for k, v in fixed.items()):
        raise ValueError('MPC policy must match the versioned encoding/backend contract')
    threshold = policy['distance_threshold']
    try:
        if not isinstance(threshold, str) or len(threshold) > 80:
            raise ValueError()
        value = Decimal(threshold)
        if not value.is_finite() or not Decimal('0.000000000001') <= value <= 181:
            raise ValueError()
        scaled = Fraction(value) ** 2 * SCALE ** 2
        limit = (scaled.numerator + scaled.denominator - 1) // scaled.denominator
        if not 0 < limit <= MAX_DISTANCE:
            raise ValueError()
    except (ValueError, InvalidOperation, OverflowError) as exc:
        raise ValueError('distance_threshold must be a positive bounded decimal string') from exc
    return dict(policy), limit


def circuit_args(policy, count, limit):
    args = [str(count), str(limit)]
    if policy.get('input_validation') == 'trusted-client':
        args.append('trusted-client')
    return args


def program_name(policy, count, limit):
    return '-'.join(['compare', *circuit_args(policy, count, limit)])


def load_policy(path=DEFAULT_POLICY):
    return validate_policy(load_json(path))


def load_mpc_cluster(path):
    return validate_mpc_cluster(load_json(path))


def validate_mpc_cluster(raw):
    cluster = validate_cluster(raw)
    endpoints = set()
    service_endpoints = {(s['host'], s['port']) for s in cluster['servers']}
    for node, original in zip(cluster['servers'], raw['servers']):
        port = original.get('mpc_port')
        address(node['host'], port)
        pair = node['host'], port
        if pair in endpoints or pair in service_endpoints:
            raise ValueError('MPC endpoint duplicates a peer or conflicts with a TLS service')
        endpoints.add(pair)
        node['mpc_port'] = port
    return cluster


def reference_compare(encoded_x, encoded_y, limit):
    """Plaintext oracle for synthetic TESTS only. Never used by a server runner."""
    if len(encoded_x) != DIMENSION or len(encoded_y) != DIMENSION:
        raise ValueError('reference requires 128 dimensions')
    def signed(values):
        if any(type(v) is not int or not 0 <= v < MODULUS for v in values):
            raise ValueError('non-canonical field input')
        return [v if v <= MODULUS // 2 else v - MODULUS for v in values]
    x, y = signed(encoded_x), signed(encoded_y)
    bound = COMPONENT_BOUND * SCALE
    return (all(-bound < v < bound for v in x + y)
            and sum((a - b) ** 2 for a, b in zip(x, y)) < limit)
