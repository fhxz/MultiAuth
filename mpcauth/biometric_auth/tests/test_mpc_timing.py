import unittest

from biometric_auth.mpc_timing import parse_timing, summarize_timings, timing_lines


LOG = '''Setup took 0.12 seconds.
BIO_MPC_RESULT=1
Spent 0.4 seconds (1.5 MB, 93 rounds, 10 CPU seconds) on the online phase and 99.2 seconds (100 MB, 4000 rounds, 40 CPU seconds) on the preprocessing/offline phase.
The following benchmarks are including preprocessing (offline phase).
Time = 99.65 seconds
Global data sent = 300 MB (all parties)
Actual preprocessing cost of program:
      323237 integer triples
'''


class TimingTests(unittest.TestCase):
    def test_instrumented_times_not_cpu_or_total_difference(self):
        timing = parse_timing(LOG)
        self.assertEqual(timing['status'], 'available')
        self.assertEqual(timing['online_ms'], 400)
        self.assertEqual(timing['offline_ms'], 99200)
        self.assertEqual(timing['setup_ms'], 120)
        self.assertEqual(timing['vm_total_ms'], 99650)
        self.assertEqual(timing['integer_triples'], 323237)
        self.assertEqual(timing['global_data_sent_mb'], 300)
        self.assertIn('后端累计', timing_lines(timing)[0])

    def test_zero_scientific_and_no_communication_details(self):
        timing = parse_timing('Spent 0 seconds on the online phase and 1.2e+2 seconds '
                              'on the preprocessing/offline phase.\n')
        self.assertEqual(timing['online_ms'], 0)
        self.assertEqual(timing['offline_ms'], 120000)
        self.assertIsNone(timing['setup_ms'])

    def test_real_native_preprocessing_cost_block(self):
        native = LOG.replace('      323237 integer triples',
                             '  Type int\n        323237        Triples\n'
                             '         33655           Bits\n  Type bit\n'
                             '         10000        Triples')
        self.assertEqual(parse_timing(native)['integer_triples'], 323237)
        self.assertEqual(parse_timing(native)['bit_triples'], 10000)

    def test_mixed_costs_are_reported_separately(self):
        native = LOG.replace('      323237 integer triples',
                             '  Type int\n           257        Triples\n'
                             '             2         daBits\n'
                             '           780   Input tuples (260 260 260)\n'
                             '  Type bit\n        191989        Triples\n'
                             '  edaBits\n             1 of length 1 (strict)\n'
                             '           257 of length 127 (strict)\n')
        timing = parse_timing(native)
        self.assertEqual(timing['integer_triples'], 257)
        self.assertEqual(timing['bit_triples'], 191989)
        self.assertEqual(timing['dabits'], 2)
        self.assertEqual(timing['edabits'], [dict(count=1, bit_length=1, strict=True),
                                           dict(count=257, bit_length=127, strict=True)])
        self.assertNotIn('bit_triples', parse_timing(LOG))
        self.assertNotIn('edabits', parse_timing(LOG))

    def test_missing_ambiguous_failed_and_multithread_are_not_estimated(self):
        for output in ('BIO_MPC_RESULT=1\nTime = 100 seconds\n', LOG+LOG,
                       '2 threads spent a total of 100 seconds on the online phase',
                       LOG.replace('99.2 seconds', '-99.2 seconds'),
                       LOG.replace('99.2 seconds', '1e999 seconds')):
            with self.subTest(output=output[:80]):
                timing = parse_timing(output)
                self.assertEqual(timing['status'], 'unavailable')
                self.assertIsNone(timing['online_ms'])
                self.assertIsNone(timing['offline_ms'])

    def test_summary_uses_maximum_not_sum(self):
        one = parse_timing(LOG)
        two = dict(one, offline_ms=99000, online_ms=450)
        results = [dict(server_id='a', status='completed', timing=one, elapsed_ms=100000),
                   dict(server_id='b', status='completed', timing=two, elapsed_ms=100010)]
        summary = summarize_timings(results)
        self.assertEqual(summary['offline_ms'], 99200)
        self.assertEqual(summary['online_ms'], 450)
        self.assertEqual(summary['elapsed_ms'], 100010)
        self.assertEqual(len(summary['per_party']), 2)
        results[1]['status'] = 'aborted'
        self.assertEqual(summarize_timings(results)['status'], 'unavailable')

    def test_old_result_has_no_fabricated_split(self):
        result = dict(server_id='a', status='completed', elapsed_ms=100000)
        self.assertEqual(summarize_timings([result])['status'], 'unavailable')


if __name__ == '__main__':
    unittest.main()
