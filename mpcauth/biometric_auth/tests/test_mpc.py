import copy
import math
import os
import socket
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from biometric_auth.mpc import (DEFAULT_SPDZ, backend, input_values, parse_result,
                                 prepare, run_local)
from biometric_auth.mpc_parameters import (load_policy, load_mpc_cluster,
        validate_policy, validate_mpc_cluster, reference_compare, program_name)
from biometric_auth.protocol import DEFAULT_CONFIG, load_json, write_json
from biometric_auth.vectors import MODULUS, SCALE, PROFILE, encode_vector


class MPCParameterTests(unittest.TestCase):
    def test_fixed_contract_and_exact_threshold(self):
        policy, limit = load_policy()
        self.assertEqual(limit, 1546188227)
        for key, value in [('modulus', '17'), ('dimension', 127),
                           ('fraction_bits', True), ('backend', 'semi'),
                           ('statistical_security', 0)]:
            invalid = dict(policy, **{key: value})
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_policy(invalid)
        for value in ('0', '-1', 'NaN', 'Infinity', '1e100000', '1e-100000', 0.6):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_policy(dict(policy, distance_threshold=value))
        self.assertEqual(validate_policy(dict(policy, distance_threshold='1'))[1], SCALE**2)

    def test_trusted_input_mode_binds_program_without_changing_threshold(self):
        policy, limit = load_policy()
        trusted, trusted_limit = validate_policy(dict(policy, input_validation='trusted-client'))
        self.assertEqual(trusted_limit, limit)
        self.assertNotEqual(program_name(trusted, 3, limit), program_name(policy, 3, limit))
        with self.assertRaises(ValueError):
            validate_policy(dict(policy, input_validation=False))

    def test_endpoints_not_service_ports(self):
        cluster = load_mpc_cluster(DEFAULT_CONFIG)
        self.assertEqual([n['mpc_port'] for n in cluster['servers']], [28100, 28101, 28102])
        for port in (28000, 28101, None, True):
            bad = copy.deepcopy(cluster)
            bad['servers'][0]['mpc_port'] = port
            with self.subTest(port=port), self.assertRaises(ValueError):
                validate_mpc_cluster(bad)
        for i, node in enumerate(cluster['servers']):
            node.update(host='192.168.1.%d' % (101+i), mpc_port=28100)
        self.assertEqual(validate_mpc_cluster(cluster)['server_count'], 3)

    def test_plaintext_oracle_strict_boundary_and_ranges(self):
        x = encode_vector([0] * 128)
        y = encode_vector([1] + [0] * 127)
        self.assertFalse(reference_compare(x, y, SCALE**2))
        self.assertTrue(reference_compare(x, y, SCALE**2+1))
        self.assertTrue(reference_compare(encode_vector([-0.5]*128),
                                          encode_vector([-0.5]*128), 1))
        for z in (8*SCALE, MODULUS-8*SCALE, 1 << 100, MODULUS//2):
            self.assertFalse(reference_compare([z]*128, [z]*128, 1))

    def test_full_field_range_formula(self):
        bound = 8 * SCALE
        for x in (0, bound-1, bound, MODULUS-bound+1, MODULUS-bound,
                  MODULUS-1, MODULUS//2, (1 << 100)+7):
            shifted = (x + bound - 1) % MODULUS
            circuit_valid = shifted >> 20 == 0 and shifted & ((1 << 20)-1) != (1 << 20)-1
            signed = x if x <= MODULUS//2 else x-MODULUS
            self.assertEqual(circuit_valid, -bound < signed < bound)

    def test_output_requires_success_and_unique_bit(self):
        self.assertTrue(parse_result('BIO_MPC_RESULT=1\n', 0))
        self.assertFalse(parse_result('BIO_MPC_RESULT=0\n', 0))
        for text, code in [('BIO_MPC_RESULT=1\nMAC fail', 1), ('', 0),
                           ('BIO_MPC_RESULT=1\nBIO_MPC_RESULT=0\n', 0),
                           ('BIO_MPC_RESULT=2\n', 0)]:
            with self.subTest(text=text), self.assertRaises(ValueError):
                parse_result(text, code)

    def test_input_preserves_large_shares_and_checks_identity(self):
        with tempfile.TemporaryDirectory() as temp:
            local = Path(temp)
            cluster = load_mpc_cluster(DEFAULT_CONFIG)
            manifest = dict(cluster=cluster)
            value = dict(schema='bio-mpc-input/v1', server_id='bio-001', party=0,
                         encoding=PROFILE, registered=[MODULUS-1]*128, candidate=[0]*128)
            write_json(local / 'shares.json', value)
            self.assertEqual(input_values(local, manifest, 0)[4:132], [MODULUS-1]*128)
            with self.assertRaises(ValueError):
                input_values(local, manifest, 1)
            value['registered'][0] = MODULUS
            write_json(local / 'shares.json', value)
            with self.assertRaises(ValueError):
                input_values(local, manifest, 0)

    def test_timeout_and_live_listener_fail_before_launch(self):
        for timeout in (0, -1, float('nan'), float('inf')):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                run_local('/not-a-job', DEFAULT_SPDZ, timeout)
        cluster = load_mpc_cluster(DEFAULT_CONFIG)
        with tempfile.TemporaryDirectory() as temp, socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            cluster['servers'][0]['mpc_port'] = listener.getsockname()[1]
            write_json(Path(temp)/'manifest.json', dict(cluster=cluster))
            with patch('biometric_auth.mpc.subprocess.Popen') as launch:
                with self.assertRaises(OSError):
                    run_local(temp, DEFAULT_SPDZ, 10)
                launch.assert_not_called()
            # Original listener remains alive.
            with socket.create_connection(listener.getsockname(), timeout=1):
                accepted, _ = listener.accept()
                accepted.close()


@unittest.skipUnless(os.environ.get('BIO_MPC_INTEGRATION') == '1',
                     'set BIO_MPC_INTEGRATION=1 for real TCP/TLS MASCOT tests')
class MASCOTIntegrationTests(unittest.TestCase):
    def test_full_field_boundaries(self):
        """Real MPC checks, bypassing client encoding with canonical shares."""
        home = Path(os.environ.get('BIO_MPC_HOME', str(DEFAULT_SPDZ)))
        cluster = load_mpc_cluster(DEFAULT_CONFIG)
        for i, node in enumerate(cluster['servers']):
            node['mpc_port'] = 28500+i
        policy, limit = load_policy()
        bound = 8*SCALE
        # Mixed signed extrema, including a canonical negative value (-1).
        legal = [bound-1, MODULUS-bound+1, MODULUS-1] + [0]*125
        cases = [('legal-extrema', legal, legal, True)]
        # Test each illegal value separately so another bad coordinate cannot
        # conceal an incorrectly accepted boundary.
        for name, z in [('positive-bound', bound), ('negative-bound', MODULUS-bound),
                        ('field-middle', MODULUS//2)]:
            vector = [z]+[0]*127
            cases.append((name, vector, vector, False))
        # This illegal signed coordinate squares to 2 in the field, below T.
        wrapped = [MODULUS - 2**64] + [0]*127
        self.assertEqual(wrapped[0]**2 % MODULUS, 2)
        cases.extend([('candidate-wrap', [0]*128, wrapped, False),
                      ('enrollment-wrap', wrapped, [0]*128, False)])
        # Four-square representations make exact D=T-1, T, T+1 possible
        # without changing policy or relying on decimal rounding.
        def four_squares(total):
            for a in range(math.isqrt(total), -1, -1):
                rest = total-a*a
                for b in range(math.isqrt(rest), -1, -1):
                    rem = rest-b*b
                    for c in range(math.isqrt(rem)+1):
                        d = math.isqrt(rem-c*c)
                        if c*c+d*d == rem:
                            return [a, b, c, d]+[0]*124
            raise AssertionError('no four-square representation')
        for offset in (-1, 0, 1):
            cases.append(('threshold-%d' % offset, [0]*128,
                          four_squares(limit+offset), offset < 0))
        with tempfile.TemporaryDirectory() as temp:
            for name, x, y, expected in cases:
                with self.subTest(case=name):
                    self.assertEqual(reference_compare(x, y, limit), expected)
                    root = prepare(Path(temp)/name, cluster, policy, home, [0]*128, [0]*128)
                    path = root/'bio-001/shares.json'
                    shares = load_json(path)
                    # Initial shares reconstruct zero. Adding the test vector
                    # to ONE party changes the secret without revealing it.
                    for key, vector in (('registered', x), ('candidate', y)):
                        shares[key] = [(v+z) % MODULUS for v, z in zip(shares[key], vector)]
                    write_json(path, shares)
                    self.assertEqual(run_local(root, home, 300), expected)

    def test_job_mismatch_and_timeout_abort(self):
        home = Path(os.environ.get('BIO_MPC_HOME', str(DEFAULT_SPDZ)))
        backend(home)
        cluster = load_mpc_cluster(DEFAULT_CONFIG)
        for i, node in enumerate(cluster['servers']):
            node['mpc_port'] = 28400+i
        policy, _ = load_policy()
        with tempfile.TemporaryDirectory() as temp:
            for scenario in ('mixed-job', 'timeout'):
                with self.subTest(scenario=scenario):
                    root = prepare(Path(temp)/scenario, cluster, policy, home, [0]*128, [0]*128)
                    if scenario == 'mixed-job':
                        path = root/'bio-002/manifest.json'
                        manifest = load_json(path)
                        manifest['job_id'] = 'different-job'
                        write_json(path, manifest)
                    with self.assertRaises(ValueError):
                        run_local(root, home, 60 if scenario == 'mixed-job' else 0.5)
                    for node in cluster['servers']:
                        result = load_json(root/node['server_id']/'result.json')
                        self.assertEqual(result['status'], 'aborted')
                        self.assertIsNone(result['accepted'])

    def test_real_tcp_tls_cases(self):
        home = Path(os.environ.get('BIO_MPC_HOME', str(DEFAULT_SPDZ)))
        backend(home)
        cluster = load_mpc_cluster(DEFAULT_CONFIG)
        # Separate test range, no conflicts with the usual demo listeners.
        for i, node in enumerate(cluster['servers']):
            node['mpc_port'] = 28300+i
        policy, _ = load_policy()
        cases = [('same', 0.125, True), ('near', 0.15, True), ('far', 0.25, False),
                 ('negative', -0.125, True), ('malicious-range', 0.125, False)]
        with tempfile.TemporaryDirectory() as temp:
            for name, candidate, expected in cases:
                with self.subTest(case=name):
                    registered = -0.125 if name == 'negative' else 0.125
                    root = prepare(Path(temp)/name, cluster, policy, home,
                                   [registered]*128, [candidate]*128)
                    if name == 'malicious-range':
                        # Both vectors become the SAME illegal huge value: a
                        # distance-only implementation would incorrectly accept.
                        path = root/'bio-001/shares.json'
                        value = load_json(path)
                        shift = (1 << 100) - SCALE//8
                        for key in ('registered', 'candidate'):
                            value[key][0] = (value[key][0] + shift) % MODULUS
                        write_json(path, value)
                    self.assertEqual(run_local(root, home, 300), expected)
                    for i, node in enumerate(cluster['servers']):
                        local = root/node['server_id']
                        self.assertEqual([p.name for p in (local/'Player-Data').glob('P*.key')],
                                         ['P%d.key' % i])
                        result = load_json(local/'result.json')
                        self.assertEqual(result['accepted'], expected)
                        self.assertNotIn('distance', result)


if __name__ == '__main__':
    unittest.main()
