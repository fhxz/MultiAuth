"""Public authentication tasks and node-local stored-share MPC input adapter.

No peer-share collection, automatic coordination, or preprocessing pool.
The public bundle is trusted deployment material, not a signed authorization.
"""

import argparse
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading

from .console import emit
from .mpc_parameters import (DEFAULT_POLICY, program_name, canonical_digest, load_policy,
                             load_mpc_cluster, validate_mpc_cluster, validate_policy)
from .protocol import (DEFAULT_CONFIG, ProtocolError, cluster_id, identifier,
                       load_json, write_json)
from .server import Store
from .vectors import PROFILE

AUTH_FIELDS = ('username', 'credential_id', 'enrollment_id', 'round_id')
JOB_SCHEMA = 'bio-mpc-job/v2'
INPUT_SCHEMA = 'bio-mpc-input/v2'


def authentication(value):
    if not isinstance(value, dict) or set(value) != set(AUTH_FIELDS):
        raise ProtocolError('unsupported authentication binding')
    return {k: identifier(value[k], k) for k in AUTH_FIELDS}


def file_digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def certificate_digest(path):
    raw = Path(path).read_bytes()
    if not re.fullmatch(rb'-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----', raw.strip()):
        raise ProtocolError('public certificate must contain exactly one PEM certificate, no private key or extras')
    return hashlib.sha256(raw).hexdigest()


def party_index(cluster, node_id):
    for i, node in enumerate(cluster['servers']):
        if node['server_id'] == node_id:
            return i
    raise ProtocolError('server id absent from task cluster')


def task_id(manifest):
    return canonical_digest({k: v for k, v in manifest.items() if k != 'job_id'})


def validate_task(manifest):
    from .mpc import SOURCE
    fields = {'schema', 'job_id', 'cluster', 'policy', 'program', 'programs_digest',
              'certificates', 'source_sha256', 'authentication'}
    if not isinstance(manifest, dict) or set(manifest) != fields or manifest['schema'] != JOB_SCHEMA:
        raise ProtocolError('unsupported stored-input MPC task')
    authentication(manifest['authentication'])
    cluster = validate_mpc_cluster(manifest['cluster'])
    policy, limit = validate_policy(manifest['policy'])
    if cluster != manifest['cluster']:
        raise ProtocolError('task cluster must use the canonical configuration')
    if (manifest['source_sha256'] != file_digest(SOURCE)
            or manifest['program'] != program_name(policy, cluster['server_count'], limit)):
        raise ProtocolError('task circuit/parameters do not match this installation')
    certs = manifest['certificates']
    if not isinstance(certs, dict) or set(certs) != {'P%d' % i for i in range(cluster['server_count'])}:
        raise ProtocolError('task must identify every MPC peer certificate')
    for digest in [manifest['programs_digest'], *certs.values()]:
        if not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest):
            raise ProtocolError('invalid task digest')
    if manifest['job_id'] != task_id(manifest):
        raise ProtocolError('task identifier does not bind its public metadata')
    return cluster, policy


def check_bundle(root, manifest):
    from .mpc import tree_digest
    if tree_digest(root / 'Programs') != manifest['programs_digest']:
        raise ProtocolError('task program files modified')
    build = load_json(root / 'build.json')
    expected = dict(policy=manifest['policy'], parties=manifest['cluster']['server_count'],
                    source=manifest['source_sha256'])
    if (build.get('spec') != expected or build.get('program') != manifest['program']
            or build.get('programs_digest') != manifest['programs_digest']):
        raise ProtocolError('task build specification mismatch')
    for name, digest in manifest['certificates'].items():
        if certificate_digest(root / 'Player-Data' / (name + '.pem')) != digest:
            raise ProtocolError('task peer certificate modified')


def openssl(*args):
    return subprocess.run(['openssl', *map(str, args)], check=True,
                          capture_output=True).stdout


def init_node(output, cluster, node_id):
    """Generate ONLY this node's identity. Distribute only the .pem file."""
    from .mpc import new_directory
    i = party_index(cluster, node_id)
    root = new_directory(output)
    cert, key = root / ('P%d.pem' % i), root / ('P%d.key' % i)
    openssl('req', '-newkey', 'rsa:2048', '-nodes', '-x509', '-sha256', '-days', '30',
            '-subj', '/CN=P%d' % i, '-addext', 'subjectAltName=DNS:P%d' % i,
            '-out', cert, '-keyout', key)
    key.chmod(0o600)
    write_json(root / 'identity.json', dict(schema='bio-mpc-node-identity/v1',
               server_id=node_id, party=i, cluster_id=cluster_id(cluster), certificate=file_digest(cert)))
    return root


def create_task(output, submission, cluster, policy, public_certs, home):
    """Public task provisioning: no original vector, state directory or private key."""
    from .mpc import SOURCE, compile_program, new_directory, tree_digest
    cluster = validate_mpc_cluster(cluster)
    policy, _ = validate_policy(policy)
    fields = set(AUTH_FIELDS) | {'schema', 'cluster_id', 'encoding', 'acknowledged_servers'}
    if (not isinstance(submission, dict) or set(submission) != fields
            or submission.get('schema') != 'bio-vector-submission/v1'
            or submission.get('cluster_id') != cluster_id(cluster)
            or submission.get('encoding') != PROFILE
            or submission.get('acknowledged_servers') != [s['server_id'] for s in cluster['servers']]):
        raise ProtocolError('submission must acknowledge all nodes with matching cluster/profile')
    auth = authentication({k: submission[k] for k in AUTH_FIELDS})
    public_certs = Path(public_certs)
    certificates = {}
    for i in range(cluster['server_count']):
        name = 'P%d' % i
        cert = public_certs / (name + '.pem')
        # Test identities are pinned self-signed certificates, not a public PKI.
        certificates[name] = certificate_digest(cert)
        openssl('verify', '-trusted', cert, '-verify_hostname', name, cert)
    build, program = compile_program(home, policy, cluster['server_count'])
    manifest = dict(schema=JOB_SCHEMA, cluster=cluster, policy=policy, authentication=auth,
                    program=program, programs_digest=tree_digest(build / 'Programs'),
                    certificates=certificates, source_sha256=file_digest(SOURCE))
    manifest['job_id'] = task_id(manifest)
    validate_task(manifest)
    root = new_directory(output)
    shutil.copytree(build / 'Programs', root / 'Programs')
    shutil.copy2(build / 'build.json', root / 'build.json')
    (root / 'Player-Data').mkdir(mode=0o700)
    for name in certificates:
        shutil.copy2(public_certs / (name + '.pem'), root / 'Player-Data' / (name + '.pem'))
    write_json(root / 'manifest.json', manifest)
    return root


def reservation_path(store, auth):
    return (store.root / 'mpc-rounds' / auth['username'] / auth['credential_id']
            / (auth['round_id'] + '.json'))


def make_input(manifest, node_id, snapshot):
    return dict(schema=INPUT_SCHEMA, server_id=node_id,
                party=party_index(manifest['cluster'], node_id), encoding=PROFILE,
                authentication=manifest['authentication'], manifest_digest=canonical_digest(manifest),
                **snapshot)


def validate_input(value, manifest, party):
    validate_task(manifest)
    if (value.get('schema') != INPUT_SCHEMA or value.get('authentication') != manifest['authentication']
            or value.get('manifest_digest') != canonical_digest(manifest)
            or value.get('party') != party):
        raise ProtocolError('stored input is bound to a different authentication task')
    identifier(value.get('registration_id'), 'registration_id')


def prepare_node(task_dir, state_dir, identity_dir, node_id, cluster, policy):
    """Prepare a single local node without loading any peer's stored shares."""
    from .mpc import new_directory
    public = Path(task_dir).resolve()
    manifest = load_json(public / 'manifest.json')
    task_cluster, task_policy = validate_task(manifest)
    if task_cluster != validate_mpc_cluster(cluster) or task_policy != validate_policy(policy)[0]:
        raise ProtocolError('task differs from locally approved cluster/policy')
    check_bundle(public, manifest)
    party = party_index(cluster, node_id)
    identity_dir = Path(identity_dir)
    name = 'P%d' % party
    cert, key = identity_dir / (name + '.pem'), identity_dir / (name + '.key')
    identity = load_json(identity_dir / 'identity.json')
    if identity != dict(schema='bio-mpc-node-identity/v1', server_id=node_id, party=party,
                        cluster_id=cluster_id(cluster), certificate=manifest['certificates'][name]):
        raise ProtocolError('local MPC identity does not match the public task')
    if file_digest(cert) != manifest['certificates'][name]:
        raise ProtocolError('local MPC certificate mismatch')
    if openssl('x509', '-in', cert, '-pubkey', '-noout') != openssl('pkey', '-in', key, '-pubout'):
        raise ProtocolError('local MPC private key does not match certificate')
    store = Store(Path(state_dir).resolve(), task_cluster, task_cluster['servers'][party])
    auth = manifest['authentication']
    with store.credential_lock(auth['username'], auth['credential_id']):
        snapshot = store._mpc_snapshot(auth)
        claim = reservation_path(store, auth)
        if claim.exists():
            raise ProtocolError('authentication round already prepared; use its existing job or submit a new round')
        root = new_directory(store.root / 'mpc-jobs' / manifest['job_id'])
        shutil.copytree(public / 'Programs', root / 'Programs')
        shutil.copy2(public / 'build.json', root / 'build.json')
        (root / 'Player-Data').mkdir(mode=0o700)
        for peer in manifest['certificates']:
            shutil.copy2(public / 'Player-Data' / (peer + '.pem'), root / 'Player-Data' / (peer + '.pem'))
        shutil.copy2(key, root / 'Player-Data' / key.name)
        (root / 'Player-Data' / key.name).chmod(0o600)
        openssl('rehash', root / 'Player-Data')
        write_json(root / 'manifest.json', manifest)
        value = make_input(manifest, node_id, snapshot)
        write_json(root / 'shares.json', value)
        write_json(root / 'source.json', dict(schema='bio-mpc-store-source/v1', state_dir=str(store.root)))
        # The durable reservation binds the frozen input and prevents creating
        # multiple jobs for the same candidate round (even with a new policy).
        write_json(claim, dict(job_id=manifest['job_id'], input_digest=canonical_digest(value)))
    return root


@contextmanager
def input_guard(local, manifest, node_id):
    """Hold the registration version stable through the COMPLETE native run."""
    cluster, _ = validate_task(manifest)
    party = party_index(cluster, node_id)
    source = load_json(local / 'source.json')
    if (not isinstance(source, dict) or set(source) != {'schema', 'state_dir'}
            or source.get('schema') != 'bio-mpc-store-source/v1'
            or not isinstance(source.get('state_dir'), str) or not Path(source['state_dir']).is_absolute()):
        raise ProtocolError('invalid local input source binding')
    store = Store(Path(source['state_dir']).resolve(), cluster, cluster['servers'][party])
    if local.resolve() != (store.root / 'mpc-jobs' / manifest['job_id']).resolve():
        raise ProtocolError('stored-input job must run in its original node-local state directory')
    auth = manifest['authentication']
    with store.credential_lock(auth['username'], auth['credential_id']):
        value = load_json(local / 'shares.json')
        expected = make_input(manifest, node_id, store._mpc_snapshot(auth))
        if value != expected:
            raise ProtocolError('local registration/candidate changed after MPC preparation')
        claim = load_json(reservation_path(store, auth))
        if claim != dict(job_id=manifest['job_id'], input_digest=canonical_digest(value)):
            raise ProtocolError('round reservation does not match this frozen MPC input')
        yield


class CompletionService:
    """One active MASCOT party per listening port, using only node-local inputs."""

    def __init__(self, store, cluster, identity, public_certs, timeout, *, require_preprocessed=False, policy_path=DEFAULT_POLICY):
        self.store, self.cluster = store, cluster
        self.identity, self.public_certs = identity, public_certs
        self.policy_path = policy_path
        self.timeout = timeout
        self.require_preprocessed = require_preprocessed
        self.lock = threading.Lock()

    def complete(self, message):
        from .mpc import DEFAULT_SPDZ
        from .protocol import PROTOCOL

        node = self.store.endpoint
        expected = dict(protocol=PROTOCOL, operation="complete", cluster_id=cluster_id(self.cluster),
                        server_id=node["server_id"], server_index=node["server_index"])
        if (set(message) != set(expected) | set(AUTH_FIELDS)
                or any(message[k] != v for k, v in expected.items())):
            raise ProtocolError("invalid completion request for this node")
        auth = authentication({k: message[k] for k in AUTH_FIELDS})
        with self.lock:
            with self.store.credential_lock(auth["username"], auth["credential_id"]):
                self.store._mpc_snapshot(auth)
            claim = reservation_path(self.store, auth)
            policy, _ = load_policy(self.policy_path)
            if claim.exists():
                job_id = identifier(load_json(claim)["job_id"], "job_id")
                local = self.store.root / "mpc-jobs" / job_id
                manifest = load_json(local / "manifest.json")
                if (validate_task(manifest) != (self.cluster, policy) or manifest["job_id"] != job_id
                        or manifest["authentication"] != auth):
                    raise ProtocolError("cached task differs from configured comparison")
            else:
                submission = dict(schema="bio-vector-submission/v1", **auth, encoding=PROFILE,
                                  cluster_id=expected["cluster_id"], acknowledged_servers=[
                                      s["server_id"] for s in self.cluster["servers"]])
                with tempfile.TemporaryDirectory() as tmp:
                    task = create_task(Path(tmp) / "task", submission, self.cluster, policy,
                                       self.public_certs, DEFAULT_SPDZ)
                    local = prepare_node(task, self.store.root, self.identity, node["server_id"],
                                         self.cluster, policy)
                options = []
                if self.require_preprocessed:
                    from .preprocessing import claim as claim_material, split_backend
                    claim_material(local, self.store.root, load_json(local / "manifest.json"), node["server_id"])
                    options = ["--spdz-home", split_backend(), "--file-preprocessing"]
                try:
                    subprocess.run([sys.executable, "-m", "biometric_auth.mpc", "run", "--node-dir", local,
                                    "--server-id", node["server_id"], "--timeout", str(self.timeout), *options],
                                   check=True)
                finally:
                    if self.require_preprocessed:
                        shutil.rmtree(local / "Player-Data")
            result = load_json(local / "result.json")
            if (result.get("authentication") != auth or result.get("server_id") != node["server_id"]
                    or result.get("job_id") != local.name or result.get("status") != "completed"
                    or type(result.get("accepted")) is not bool):
                raise ProtocolError("no completed MPC verdict for this request")
            if self.require_preprocessed and result.get("timing", {}).get("execution") != "file-preprocessing":
                raise ProtocolError("cached verdict did not use the reserved preprocessing batch")
            return dict(message, ok=True, dimension=128, **{k: result[k] for k in
                        ("accepted", "status", "job_id", "timing", "elapsed_ms")})


def main(argv=None):
    from .mpc import DEFAULT_SPDZ
    parser = argparse.ArgumentParser(description='Bind public MPC tasks to node-local stored biometric shares')
    commands = parser.add_subparsers(dest='command', required=True)
    for name in ('init-node', 'create-task', 'prepare-node'):
        sub = commands.add_parser(name)
        sub.add_argument('--config', type=Path, default=DEFAULT_CONFIG)
        if name != 'init-node':
            sub.add_argument('--policy', type=Path, default=DEFAULT_POLICY)
        if name != 'create-task':
            sub.add_argument('--server-id', required=True)
        if name != 'prepare-node':
            sub.add_argument('--output-dir', type=Path, required=True)
        if name == 'create-task':
            sub.add_argument('--submission-file', type=Path, required=True)
            sub.add_argument('--public-certs', type=Path, required=True)
            sub.add_argument('--spdz-home', type=Path, default=DEFAULT_SPDZ)
        if name == 'prepare-node':
            sub.add_argument('--task-dir', type=Path, required=True)
            sub.add_argument('--state-dir', type=Path, required=True)
            sub.add_argument('--identity-dir', type=Path, required=True)
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        cluster = load_mpc_cluster(args.config)
        if args.command == 'init-node':
            path = init_node(args.output_dir, cluster, args.server_id)
            emit('已生成本机 MPC 身份：{}；只交换 .pem 公钥证书，不交换 .key。'.format(path))
        elif args.command == 'create-task':
            policy, _ = load_policy(args.policy)
            path = create_task(args.output_dir, load_json(args.submission_file), cluster, policy,
                               args.public_certs, args.spdz_home)
            emit('已生成公共 MPC 任务包：{}（不含向量、份额或私钥）'.format(path))
        else:
            policy, _ = load_policy(args.policy)
            path = prepare_node(args.task_dir, args.state_dir, args.identity_dir, args.server_id, cluster, policy)
            emit('已准备本节点的 MPC 输入：{}；尚未开始比较。'.format(path),
                 '手动运行：python3 -m biometric_auth.mpc run --server-id {} --node-dir {}'.format(
                     shlex.quote(args.server_id), shlex.quote(str(path))))
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print('本地 MPC 接入错误：{}'.format(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
