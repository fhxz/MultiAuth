import base64
import copy
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from biometric_auth.client import prepare_messages, distribute
from biometric_auth import mpc
from biometric_auth.mpc_parameters import load_mpc_cluster, load_policy
from biometric_auth.mpc_store import (CompletionService, init_node, create_task, prepare_node, validate_task,
                                      input_guard, task_id, file_digest)
from biometric_auth.protocol import DEFAULT_CONFIG, ProtocolError, cluster_id, load_json, write_json
from biometric_auth.server import Store
from biometric_auth.vectors import PROFILE, unpack_share, MODULUS, synthetic_face_encoding, synthetic_candidate


def submission(cluster, messages):
    return dict(schema='bio-vector-submission/v1',
                **{k: messages[0][k] for k in ('username', 'credential_id', 'enrollment_id', 'round_id')},
                encoding=PROFILE, cluster_id=cluster_id(cluster),
                acknowledged_servers=[n['server_id'] for n in cluster['servers']])


class StoredInputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.fixture.cleanup)
        cls.assets = Path(cls.fixture.name)
        cls.cluster = load_mpc_cluster(DEFAULT_CONFIG)
        cls.policy, limit = load_policy()
        cls.public = cls.assets / 'public'
        cls.public.mkdir()
        for i, node in enumerate(cls.cluster['servers']):
            identity = init_node(cls.assets / node['server_id'], cls.cluster, node['server_id'])
            shutil.copy2(identity / ('P%d.pem' % i), cls.public / ('P%d.pem' % i))
        # Unit fixtures are NEVER executed as MPC. Real tests below compile/run
        # the unmodified compare.mpc through the installed MASCOT binary.
        cls.program = 'compare-3-%d' % limit
        cls.build = cls.assets / 'build'
        write_json(cls.build / 'Programs/Schedules' / (cls.program + '.sch'), {'unit_fixture': True})
        write_json(cls.build / 'build.json', dict(program=cls.program,
                   spec=dict(policy=cls.policy, parties=3, source=file_digest(mpc.SOURCE)),
                   programs_digest=mpc.tree_digest(cls.build / 'Programs')))

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.enroll = prepare_messages('enroll', self.cluster, 'alice', 'bio_1', [0.125]*128)
        self.candidate = prepare_messages('authenticate', self.cluster, 'alice', 'bio_1', [0.15]*128,
                                           self.enroll[0]['enrollment_id'], 'round_test')
        self.stores = []
        for node, first, second in zip(self.cluster['servers'], self.enroll, self.candidate):
            store = Store(self.root / node['server_id'], self.cluster, node)
            store.handle(first)
            store.handle(second)
            self.stores.append(store)
        with patch.object(mpc, 'compile_program', return_value=(self.build, self.program)):
            self.task = create_task(self.root / 'task', submission(self.cluster, self.candidate),
                                    self.cluster, self.policy, self.public, '/unused')
        self.manifest = load_json(self.task / 'manifest.json')

    def prepare(self, i=0):
        node = self.cluster['servers'][i]['server_id']
        return prepare_node(self.task, self.stores[i].root, self.assets / node,
                            node, self.cluster, self.policy)

    def test_completed_round_retry_is_bound_to_current_registration(self):
        local = self.prepare()
        node = self.cluster["servers"][0]["server_id"]
        msg = self.candidate[0]
        request = {k: v for k, v in msg.items() if k not in ("encoding", "share_b64")}
        request["operation"] = "complete"
        service = CompletionService(self.stores[0], self.cluster, self.assets / node, self.public, 10)
        write_json(local / "result.json", dict(authentication=self.manifest["authentication"],
                   server_id=node, job_id=local.name, status="completed", accepted=False,
                   elapsed_ms=10, timing={}))
        self.assertIs(service.complete(request)["accepted"], False)
        with self.assertRaises(ProtocolError):
            service.complete(dict(request, round_id="another-round"))
        self.stores[0].handle(prepare_messages("enroll", self.cluster, "alice", "bio_1", [0.2]*128)[0])
        with self.assertRaises(ProtocolError):
            service.complete(request)

    def test_public_task_contains_no_shares_or_private_keys(self):
        self.assertFalse(list(self.task.rglob('*.key')))
        self.assertFalse(list(self.task.rglob('shares.json')))
        self.assertNotIn('share_b64', str(self.manifest))
        self.assertEqual(validate_task(self.manifest), (self.cluster, self.policy))
        for field in ('username', 'credential_id', 'enrollment_id', 'round_id'):
            changed = copy.deepcopy(self.manifest)
            changed['authentication'][field] += '-different'
            self.assertNotEqual(task_id(changed), self.manifest['job_id'])
            with self.assertRaises(ProtocolError):
                validate_task(changed)
        for field in ('policy', 'cluster', 'source_sha256', 'certificates', 'programs_digest'):
            changed = copy.deepcopy(self.manifest)
            changed[field] = {}
            self.assertNotEqual(task_id(changed), self.manifest['job_id'])

    def test_exclusive_public_receipt_does_not_overwrite(self):
        path = self.root/'submission.json'
        write_json(path, {'round_id': 'first'}, overwrite=False)
        before = path.read_bytes()
        with self.assertRaises(FileExistsError):
            write_json(path, {'round_id': 'second'}, overwrite=False)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(list(self.root.glob('submission.json.*')), [])

    def test_existing_local_shares_imported_without_resharing(self):
        for i, node in enumerate(self.cluster['servers']):
            local = self.prepare(i)
            value = load_json(local / 'shares.json')
            self.assertEqual(value['registered'], unpack_share(base64.b64decode(self.enroll[i]['share_b64'])))
            self.assertEqual(value['candidate'], unpack_share(base64.b64decode(self.candidate[i]['share_b64'])))
            inputs = mpc.input_values(local, self.manifest, i)
            self.assertEqual(inputs[4:132], value['registered'])
            self.assertEqual(inputs[132:], value['candidate'])
            self.assertEqual(len(inputs), 260)
            self.assertEqual([p.name for p in (local/'Player-Data').glob('*.key')], ['P%d.key' % i])
            self.assertEqual((local/'shares.json').stat().st_mode & 0o777, 0o600)
            self.assertEqual(value['authentication'], self.manifest['authentication'])
            with input_guard(local, self.manifest, node['server_id']):
                pass

    def test_refuse_unapproved_policy_topology_and_wrong_identity(self):
        args = [self.task, self.stores[0].root, self.assets/'bio-001', 'bio-001']
        changed = copy.deepcopy(self.cluster)
        changed['servers'][0]['mpc_port'] += 100
        with self.assertRaisesRegex(ProtocolError, 'approved'):
            prepare_node(*args, changed, self.policy)
        with self.assertRaisesRegex(ProtocolError, 'approved'):
            prepare_node(*args, self.cluster, dict(self.policy, distance_threshold='0.7'))
        with self.assertRaises((ProtocolError, FileNotFoundError)):
            prepare_node(self.task, self.stores[0].root, self.assets/'bio-002',
                         'bio-001', self.cluster, self.policy)
        self.assertFalse((self.stores[0].root/'mpc-jobs').exists())

    def test_changed_bundle_or_missing_candidate_rejected(self):
        candidate = self.stores[0].pending_path('alice', 'bio_1', 'round_test')
        candidate.rename(candidate.with_suffix('.saved'))
        with self.assertRaises(ProtocolError):
            self.prepare()
        write_json(self.task/'build.json', {})
        with self.assertRaisesRegex(ProtocolError, 'specification'):
            self.prepare()

    def test_public_certificate_cannot_smuggle_private_key(self):
        from biometric_auth.mpc_store import certificate_digest
        cert = self.task/'Player-Data/P0.pem'
        # Simulate a mistakenly combined cert+key PEM file (local test only).
        with cert.open('ab') as handle:
            handle.write((self.assets/'bio-001/P0.key').read_bytes())
        with self.assertRaisesRegex(ProtocolError, 'no private key'):
            certificate_digest(cert)

    def test_stored_record_identity_version_and_encoding_validated(self):
        reg = self.stores[0].registration_path('alice', 'bio_1')
        saved = load_json(reg)
        for field, bad in [('username', 'bob'), ('credential_id', 'another'),
                           ('enrollment_id', 'old'), ('server_id', 'bio-002'),
                           ('registration_id', 'replaced'), ('encoding', {}), ('share_b64', 'bad')]:
            with self.subTest(field=field):
                write_json(reg, dict(saved, **{field: bad}))
                with self.assertRaises(ValueError):
                    self.prepare()
                write_json(reg, saved)

    def test_round_prepared_once_and_stale_registration_cannot_run(self):
        local = self.prepare()
        with self.assertRaisesRegex(ProtocolError, 'already prepared'):
            self.prepare()
        old_input = (local/'shares.json').read_bytes()
        self.stores[0].handle(prepare_messages('enroll', self.cluster, 'alice', 'bio_1', [0.5]*128)[0])
        with patch.object(mpc, '_run_party') as launch:
            with self.assertRaises(ProtocolError):
                mpc.run_party(local, 'bio-001', '/unused')
            launch.assert_not_called()
        self.assertEqual((local/'shares.json').read_bytes(), old_input)

    def test_modified_snapshot_or_reservation_and_copied_job_rejected(self):
        local = self.prepare()
        path = local/'shares.json'
        original = load_json(path)
        changed = copy.deepcopy(original)
        changed['candidate'][0] = (changed['candidate'][0]+1) % MODULUS
        write_json(path, changed)
        with self.assertRaisesRegex(ProtocolError, 'changed'):
            with input_guard(local, self.manifest, 'bio-001'):
                pass
        write_json(path, original)
        copied = self.root/'copied-job'
        shutil.copytree(local, copied)
        with self.assertRaisesRegex(ProtocolError, 'original'):
            with input_guard(copied, self.manifest, 'bio-001'):
                pass
        claim = self.stores[0].root/'mpc-rounds/alice/bio_1/round_test.json'
        write_json(claim, dict(job_id=self.manifest['job_id'], input_digest='0'*64))
        with self.assertRaisesRegex(ProtocolError, 'reservation'):
            with input_guard(local, self.manifest, 'bio-001'):
                pass

    def test_lock_blocks_registration_in_another_process_and_releases(self):
        local = self.prepare()
        write_json(self.root/'cluster.json', self.cluster)
        new = prepare_messages('enroll', self.cluster, 'alice', 'bio_1', [0.5]*128)[0]
        write_json(self.root/'new.json', new)
        script = ('from pathlib import Path; import sys\n'
                  'from biometric_auth.server import Store\n'
                  'from biometric_auth.protocol import load_json, ProtocolError\n'
                  'root=Path(sys.argv[1]); cluster=load_json(root/"cluster.json")\n'
                  'try:\n'
                  ' Store(root/"bio-001",cluster,cluster["servers"][0]).handle(load_json(root/"new.json"))\n'
                  'except ProtocolError as e:\n'
                  ' sys.exit(0 if "busy" in str(e) else 1)\n'
                  'sys.exit(2)\n')
        with input_guard(local, self.manifest, 'bio-001'):
            result = subprocess.run([sys.executable, '-c', script, str(self.root)],
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.stores[0].handle(new)['status'], 'replaced')


@unittest.skipUnless(os.environ.get('BIO_MPC_INTEGRATION') == '1', 'real MASCOT opt-in')
class StoredInputIntegrationTests(unittest.TestCase):
    def test_tls_distribution_then_node_local_mascot(self):
        from biometric_auth.certificates import generate
        from biometric_auth.demo import wait_ready, stop, PROJECT
        from biometric_auth.tests.test_network import free_port
        home = Path(os.environ.get('BIO_MPC_HOME', str(mpc.DEFAULT_SPDZ)))
        mpc.backend(home)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cluster = load_mpc_cluster(DEFAULT_CONFIG)
            for i, node in enumerate(cluster['servers']):
                node['host'] = node['listen_host'] = '127.0.0.%d' % (i+1)
                node['port'] = free_port(node['host'])
                node['mpc_port'] = 28600+i
            source = dict(host='127.0.0.1', port=free_port('127.0.0.1'))
            write_json(root/'cluster.json', cluster)
            generate(cluster, root/'tls')
            (root/'public').mkdir()
            policy, _ = load_policy()
            servers, logs, runners = [], [], []
            try:
                for i, node in enumerate(cluster['servers']):
                    name = node['server_id']
                    identity = init_node(root/('identity-'+name), cluster, name)
                    shutil.copy2(identity/('P%d.pem' % i), root/'public'/('P%d.pem' % i))
                    log = (root/(name+'.log')).open('w')
                    logs.append(log)
                    process = subprocess.Popen([sys.executable, '-m', 'biometric_auth.server',
                        '--config', str(root/'cluster.json'), '--server-id', name,
                        '--state-dir', str(root/name), '--cert-file', str(root/'tls'/(name+'.pem')),
                        '--key-file', str(root/'tls'/(name+'.key')), '--hide-sensitive'],
                        cwd=PROJECT, stdout=log, stderr=subprocess.STDOUT)
                    servers.append(process)
                    wait_ready(node, root/'tls/ca.pem', process)
                template = synthetic_face_encoding()
                first = prepare_messages('enroll', cluster, 'alice', 'bio_1', template)
                distribute(cluster, source, root/'tls/ca.pem', first)
                for label, accepted in [('same', True), ('near', True), ('far', False)]:
                    vector = synthetic_candidate(template, label)
                    second = prepare_messages('authenticate', cluster, 'alice', 'bio_1', vector,
                                               first[0]['enrollment_id'], 'round_'+label)
                    distribute(cluster, source, root/'tls/ca.pem', second)
                    task = create_task(root/('task-'+label), submission(cluster, second), cluster, policy,
                                       root/'public', home)
                    local_dirs = []
                    for node in cluster['servers']:
                        name = node['server_id']
                        local = prepare_node(task, root/name, root/('identity-'+name), name, cluster, policy)
                        local_dirs.append(local)
                        log = (root/(name+'-'+label+'.log')).open('w')
                        logs.append(log)
                        runners.append(subprocess.Popen([sys.executable, '-m', 'biometric_auth.mpc', 'run',
                            '--server-id', name, '--node-dir', str(local), '--spdz-home', str(home)],
                            cwd=PROJECT, stdout=log, stderr=subprocess.STDOUT))
                    for process in runners:
                        self.assertEqual(process.wait(timeout=320), 0)
                    runners.clear()
                    for node, local in zip(cluster['servers'], local_dirs):
                        result = load_json(local/'result.json')
                        self.assertIs(result['accepted'], accepted)
                        self.assertEqual(result['status'], 'completed')
                        self.assertEqual(result['authentication']['round_id'], 'round_'+label)
                        with self.assertRaises(FileExistsError):
                            mpc.run_party(local, node['server_id'], home)
                    self.assertFalse(list(task.rglob('*.key')))
            finally:
                stop(runners)
                stop(servers)
                for log in logs:
                    log.close()


if __name__ == '__main__':
    unittest.main()
