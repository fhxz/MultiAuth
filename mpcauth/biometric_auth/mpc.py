"""Real MP-SPDZ/MASCOT runner, with optional node-local stored-input binding."""

import argparse
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

from .client import load_vector
from .console import emit, now
from .mpc_parameters import (DEFAULT_POLICY, circuit_args, program_name, canonical_digest, load_policy,
                             load_mpc_cluster, validate_policy)
from .mpc_timing import parse_timing, summarize_timings, timing_lines
from .protocol import DEFAULT_CONFIG, PACKAGE, RUNTIME, load_json, write_json, identifier
from .vectors import synthetic_face_encoding, synthetic_candidate, MODULUS, PROFILE, encode_vector, split_vector, pack_share

SOURCE = PACKAGE / 'mpc/compare.mpc'
DEFAULT_SPDZ = RUNTIME / 'mp-spdz-0.4.3'
RESULT_RE = re.compile(r'^BIO_MPC_RESULT=([01])$', re.MULTILINE)


def backend(home):
    home = Path(home).resolve()
    candidates = [home / 'mascot-party.x']
    cpuinfo = Path('/proc/cpuinfo')
    if cpuinfo.exists():
        flags = set(cpuinfo.read_text().split())
        if {'adx', 'avx2', 'bmi2', 'aes', 'pclmulqdq'} <= flags:
            candidates.append(home / 'bin/Linux-adx/mascot-party.x')
    candidates.append(home / 'bin/Linux-amd64/mascot-party.x')
    binary = next((p for p in candidates if p.is_file() and os.access(p, os.X_OK)), None)
    if not (home / 'compile.py').is_file() or binary is None:
        raise ValueError('MP-SPDZ v0.4.3 not installed; see biometric_auth/mpc/README.md '
                         'and scripts/setup_biometric_mpc.sh, or pass --spdz-home')
    return home, binary


def tree_digest(root):
    return canonical_digest({str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
                             for p in sorted(Path(root).rglob('*')) if p.is_file()})


def compile_program(home, policy, count):
    home, _ = backend(home)
    _, limit = validate_policy(policy)
    spec = dict(policy=policy, parties=count, source=hashlib.sha256(SOURCE.read_bytes()).hexdigest())
    build = RUNTIME / 'mpc-builds' / canonical_digest(spec)
    if build.exists():
        saved = load_json(build / 'build.json')
        if saved['spec'] != spec or saved['programs_digest'] != tree_digest(build / 'Programs'):
            raise ValueError('cached MPC build modified; use a fresh build directory')
        return build, saved['program']
    build.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='compile-', dir=build.parent) as temporary:
        temp = Path(temporary)
        with (temp / 'compile.log').open('w') as log:
            command = [sys.executable, str(home / 'compile.py'), '-P', str(MODULUS),
                       str(SOURCE), *circuit_args(policy, count, limit)]
            try:
                result = subprocess.run(command, cwd=temp, stdout=log, stderr=subprocess.STDOUT,
                                        timeout=300, check=False)
            except subprocess.TimeoutExpired as exc:
                raise ValueError('MPC compilation timed out') from exc
        if result.returncode:
            raise ValueError('MPC compilation failed:\n' + (temp / 'compile.log').read_text()[-6000:])
        program = program_name(policy, count, limit)
        if not (temp / 'Programs/Schedules' / (program + '.sch')).is_file():
            raise ValueError('MP-SPDZ did not produce the expected schedule')
        write_json(temp / 'build.json', dict(spec=spec, program=program,
                   programs_digest=tree_digest(temp / 'Programs')))
        # Exclusive publication; never overwrite an existing build.
        shutil.copytree(temp, build)
    return build, program


def new_directory(path):
    path = Path(path).resolve()
    path.mkdir(parents=True, mode=0o700, exist_ok=False)
    return path


def prepare(output, cluster, policy, home, registered, candidate):
    """Client-side experimental provisioning. Each node bundle has ONLY its shares/key."""
    x, y = encode_vector(registered), encode_vector(candidate)
    count = cluster['server_count']
    build, program = compile_program(home, policy, count)
    root = new_directory(output)
    first, second = split_vector(x, count), split_vector(y, count)
    nodes = []
    for i, node in enumerate(cluster['servers']):
        local = root / node['server_id']
        local.mkdir(mode=0o700)
        data = local / 'Player-Data'
        data.mkdir(mode=0o700)
        shutil.copytree(build / 'Programs', local / 'Programs')
        shutil.copy2(build / 'build.json', local / 'build.json')
        cert, key = data / ('P%d.pem' % i), data / ('P%d.key' % i)
        subprocess.run(['openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-x509',
                        '-sha256', '-days', '30', '-subj', '/CN=P%d' % i,
                        '-addext', 'subjectAltName=DNS:P%d' % i,
                        '-out', str(cert), '-keyout', str(key)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        key.chmod(0o600)
        write_json(local / 'shares.json', dict(schema='bio-mpc-input/v1',
                   server_id=node['server_id'], party=i, encoding=PROFILE,
                   registered=first[i], candidate=second[i]))
        nodes.append(local)
    fingerprints = {}
    for i, local in enumerate(nodes):
        pem = local / 'Player-Data' / ('P%d.pem' % i)
        fingerprints['P%d' % i] = hashlib.sha256(pem.read_bytes()).hexdigest()
        for other in nodes:
            if other != local:
                shutil.copy2(pem, other / 'Player-Data' / pem.name)
    manifest = dict(schema='bio-mpc-job/v1', job_id=secrets.token_hex(16),
                    cluster=cluster, policy=policy, program=program,
                    programs_digest=tree_digest(build / 'Programs'), certificates=fingerprints,
                    source_sha256=hashlib.sha256(SOURCE.read_bytes()).hexdigest())
    write_json(root / 'manifest.json', manifest)
    for local in nodes:
        write_json(local / 'manifest.json', manifest)
        subprocess.run(['openssl', 'rehash', str(local / 'Player-Data')], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    return root


def input_values(local, manifest, party):
    value = load_json(local / 'shares.json')
    expected_schema = 'bio-mpc-input/v2' if manifest.get('schema') == 'bio-mpc-job/v2' else 'bio-mpc-input/v1'
    if (value.get('schema') != expected_schema or value.get('encoding') != PROFILE
            or type(value.get('party')) is not int or value['party'] != party
            or value.get('server_id') != manifest['cluster']['servers'][party]['server_id']):
        raise ValueError('MPC input belongs to a different node/encoding')
    if expected_schema == 'bio-mpc-input/v2':
        from .mpc_store import validate_input
        validate_input(value, manifest, party)
    x, y = value.get('registered', []), value.get('candidate', [])
    pack_share(x)
    pack_share(y)
    digest = canonical_digest(manifest)
    return [int(digest[i:i+16], 16) for i in range(0, 64, 16)] + x + y


def parse_result(output, returncode):
    bits = RESULT_RE.findall(output)
    if returncode != 0 or len(bits) != 1:
        raise ValueError('MASCOT failed or no unique verified result; inspect mpc.log')
    return bits[0] == '1'


def stop_process(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def run_party(local, node_id, home, timeout=300, *, file_preprocessing=False):
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError('timeout must be positive and finite')
    local = Path(local).resolve()
    manifest = load_json(local / 'manifest.json')
    if file_preprocessing != (local / 'preprocessed.json').is_file():
        raise ValueError('MPC execution mode differs from reserved material')
    if manifest.get('schema') == 'bio-mpc-job/v2':
        from .mpc_store import input_guard
        # The lock spans input validation, native execution and final MAC checks.
        # Registration replacement and concurrent runs fail busy, not race.
        with input_guard(local, manifest, node_id):
            return _run_party(local, node_id, home, timeout, file_preprocessing=file_preprocessing)
    return _run_party(local, node_id, home, timeout, file_preprocessing=file_preprocessing)


def _run_party(local, node_id, home, timeout=300, *, file_preprocessing=False):
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError('timeout must be positive and finite')
    local = Path(local).resolve()
    _, binary = backend(home)
    manifest = load_json(local / 'manifest.json')
    if manifest.get('schema') not in ('bio-mpc-job/v1', 'bio-mpc-job/v2'):
        raise ValueError('unsupported MPC job')
    identifier(manifest.get('job_id'), 'job_id')
    policy, limit = validate_policy(manifest['policy'])
    # Reuse the full cluster validator without requiring a shared filesystem.
    cluster = load_mpc_cluster_from_manifest(manifest)
    party = next((i for i, n in enumerate(cluster['servers']) if n['server_id'] == node_id), None)
    if party is None:
        raise ValueError('server id absent from MPC job')
    node = cluster['servers'][party]
    expected_program = program_name(policy, cluster['server_count'], limit)
    if (manifest['program'] != expected_program
            or manifest['source_sha256'] != hashlib.sha256(SOURCE.read_bytes()).hexdigest()
            or manifest['programs_digest'] != tree_digest(local / 'Programs')):
        raise ValueError('MPC program/version mismatch')
    build = load_json(local / 'build.json')
    if (build['programs_digest'] != manifest['programs_digest']
            or build['spec'] != dict(policy=policy, parties=cluster['server_count'],
                                    source=manifest['source_sha256'])):
        raise ValueError('MPC build parameters mismatch')
    for i in range(cluster['server_count']):
        pem = local / 'Player-Data' / ('P%d.pem' % i)
        if hashlib.sha256(pem.read_bytes()).hexdigest() != manifest['certificates']['P%d' % i]:
            raise ValueError('MPC certificate fingerprint mismatch')
    if not (local / 'Player-Data' / ('P%d.key' % party)).is_file():
        raise ValueError('local MPC private key missing')
    values = input_values(local, manifest, party)
    # A bundle is single-use, including after abort. Re-prepare fresh jobs.
    with (local / 'started.json').open('x') as marker:
        json.dump(dict(job_id=manifest['job_id'], started_at=now()), marker)
    hosts = local / 'hosts.txt'
    hosts.write_text(''.join('{}:{}\n'.format(s['host'], s['mpc_port'])
                             for s in cluster['servers']))
    (local / 'Player-Data' / ('Input-P%d-0' % party)).write_text(
        '\n'.join(map(str, values)) + '\n')
    command = [str(binary), '-N', str(cluster['server_count']), '-p', str(party),
               '-ip', str(hosts), '-P', str(MODULUS), '-S', str(policy['statistical_security']),
               # Official small-batch sacrifice setting: 1024 rather than
               # 10368 minimum outputs; retains the 40-bit security target.
               '-e', '-d', '-b', '8192', '-B', '5', '-v', '-OF', '.', manifest['program']]
    if file_preprocessing:
        command.insert(1, '-F')
    start = time.perf_counter()
    started_at = now()
    emit('[{}] 开始独立 MPC 比较：{}'.format(node_id, started_at),
         '[{}] MPC IP:端口：{}:{}'.format(node_id, node['host'], node['mpc_port']))
    result = dict(schema='bio-mpc-result/v1', job_id=manifest['job_id'], server_id=node_id,
                  manifest_digest=canonical_digest(manifest), accepted=None, status='aborted',
                  started_at=started_at)
    if manifest['schema'] == 'bio-mpc-job/v2':
        result['authentication'] = manifest['authentication']
    process = None
    try:
        with (local / 'mpc.log').open('w') as log:
            process = subprocess.Popen(command, cwd=local, stdin=subprocess.DEVNULL,
                                       stdout=log, stderr=subprocess.STDOUT)
            process.wait(timeout=timeout)
        output = (local / 'mpc.log').read_text()
        accepted = parse_result(output, process.returncode)
        timing = parse_timing(output)
        if file_preprocessing:
            batch = load_json(local / 'preprocessed.json')
            timing.update(execution='file-preprocessing', offline_ms=batch['offline_ms'],
                          offline_sent_bytes=batch['offline_sent_bytes'])
        result.update(accepted=accepted, status='completed', timing=timing)
    except (OSError, ValueError, subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
        result['error'] = str(exc) or type(exc).__name__
        raise
    finally:
        # The parent may send SIGTERM just as this node times out. Do not let a
        # second interruption skip child cleanup or the atomic aborted result.
        handlers = {sig: signal.signal(sig, signal.SIG_IGN)
                    for sig in (signal.SIGTERM, signal.SIGINT)}
        try:
            if process is not None:
                stop_process(process)
            result.update(ended_at=now(), elapsed_ms=(time.perf_counter()-start)*1000)
            write_json(local / 'result.json', result)
            emit('[{}] 结束独立 MPC 比较：{}'.format(node_id, result['ended_at']),
                 '[{}] MPC 进程耗时：{:.3f} 毫秒'.format(node_id, result['elapsed_ms']))
        finally:
            for sig, handler in handlers.items():
                signal.signal(sig, handler)
    emit('[{}] 认证结果：{}'.format(node_id, '通过' if result['accepted'] else '不通过'))
    emit(*timing_lines(result['timing'], '[{}] '.format(node_id)))
    return result


def load_mpc_cluster_from_manifest(manifest):
    from .mpc_parameters import validate_mpc_cluster
    return validate_mpc_cluster(manifest['cluster'])


def run_local(root, home, timeout):
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError('timeout must be positive and finite')
    manifest = load_json(Path(root) / 'manifest.json')
    cluster = load_mpc_cluster_from_manifest(manifest)
    # Native MP-SPDZ listeners bind wildcard interfaces, unlike the TLS service.
    if len({n['mpc_port'] for n in cluster['servers']}) != cluster['server_count']:
        raise ValueError('local demo requires distinct MPC ports, even on different loopback IPs')
    sockets = []
    processes = []
    try:
        for node in cluster['servers']:
            if not ipaddress.ip_address(node['host']).is_loopback:
                raise ValueError('demo only starts local loopback nodes; use run on each remote host')
            sock = socket.socket()
            sockets.append(sock)
            # Ignore prior connections in TIME_WAIT, but never reuse a live listener.
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((node['host'], node['mpc_port']))
            sock.listen()
    finally:
        for sock in sockets:
            sock.close()
    try:
        for node in cluster['servers']:
            command = [sys.executable, '-m', 'biometric_auth.mpc', 'run', '--node-dir',
                       str(Path(root) / node['server_id']), '--server-id', node['server_id'],
                       '--spdz-home', str(Path(home).resolve()), '--timeout', str(timeout)]
            processes.append(subprocess.Popen(command, cwd=PACKAGE.parent))
        deadline = time.monotonic() + timeout + 15
        while any(p.poll() is None for p in processes):
            if any(p.poll() not in (None, 0) for p in processes):
                raise ValueError('MPC node failed; peers stopped, inspect node logs')
            if time.monotonic() > deadline:
                raise ValueError('local MPC job timed out')
            time.sleep(0.1)
        if any(p.returncode != 0 for p in processes):
            raise ValueError('MPC node failed; inspect node logs')
        results = [load_json(Path(root) / n['server_id'] / 'result.json') for n in cluster['servers']]
        digest = canonical_digest(manifest)
        if any(r['status'] != 'completed' or type(r['accepted']) is not bool
               or r['manifest_digest'] != digest or r['accepted'] != results[0]['accepted']
               for r in results):
            raise ValueError('MPC results inconsistent; no authentication decision')
        emit('联合比较结果：' + ('通过' if results[0]['accepted'] else '不通过'))
        timing = summarize_timings(results)
        timing.update(job_id=manifest['job_id'], manifest_digest=digest)
        write_json(Path(root) / 'timing-summary.json', timing)
        emit(*timing_lines(timing, '[三节点逐项最大值] ' if len(results) == 3 else '[各节点逐项最大值] '))
        emit('计时说明：离线与在线为后端分阶段累计统计；本次仍按需交错执行预处理。')
        return results[0]['accepted']
    finally:
        for process in processes:
            stop_process(process)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Standalone biometric MP-SPDZ/MASCOT; real TCP + TLS')
    commands = parser.add_subparsers(dest='command', required=True)
    for name in ('parameters', 'build', 'prepare', 'demo'):
        sub = commands.add_parser(name)
        sub.add_argument('--config', type=Path, default=DEFAULT_CONFIG)
        sub.add_argument('--policy', type=Path, default=DEFAULT_POLICY)
        if name != 'parameters':
            sub.add_argument('--spdz-home', type=Path, default=DEFAULT_SPDZ)
        if name in ('prepare', 'demo'):
            sub.add_argument('--output-dir', type=Path)
            sub.add_argument('--registered-vector', type=Path)
            sub.add_argument('--candidate-vector', type=Path)
            sub.add_argument('--case', choices=['same', 'near', 'far'], default='same')
        if name == 'demo':
            sub.add_argument('--timeout', type=float, default=300)
    sub = commands.add_parser('run')
    sub.add_argument('--file-preprocessing', action='store_true')
    sub.add_argument('--node-dir', type=Path, required=True)
    sub.add_argument('--server-id', required=True)
    sub.add_argument('--spdz-home', type=Path, default=DEFAULT_SPDZ)
    sub.add_argument('--timeout', type=float, default=300)
    args = parser.parse_args(argv)
    os.umask(0o077)
    def interrupted(signum, frame):
        raise KeyboardInterrupt()
    previous = signal.signal(signal.SIGTERM, interrupted)
    try:
        if args.command == 'run':
            run_party(args.node_dir, args.server_id, args.spdz_home, args.timeout,
                      file_preprocessing=args.file_preprocessing)
            return 0
        if args.command == 'demo' and (not math.isfinite(args.timeout) or args.timeout <= 0):
            raise ValueError('timeout must be positive and finite')
        cluster = load_mpc_cluster(args.config)
        policy, limit = load_policy(args.policy)
        if args.command == 'parameters':
            emit(json.dumps(dict(policy=policy, threshold_squared_integer=str(limit),
                                 servers=cluster['servers']), indent=2, ensure_ascii=False))
            return 0
        if args.command == 'build':
            build, program = compile_program(args.spdz_home, policy, cluster['server_count'])
            emit('MPC 编译完成：{} ({})'.format(build, program))
            return 0
        if bool(args.registered_vector) != bool(args.candidate_vector):
            raise ValueError('provide both --registered-vector and --candidate-vector')
        if args.registered_vector:
            registered, candidate = load_vector(args.registered_vector), load_vector(args.candidate_vector)
        else:
            registered = synthetic_face_encoding()
            candidate = synthetic_candidate(registered, args.case)
        output = args.output_dir or RUNTIME / 'mpc-jobs' / ('job-' + secrets.token_hex(8))
        if output.exists():
            raise ValueError('output directory already exists; select a new directory')
        root = prepare(output, cluster, policy, args.spdz_home, registered, candidate)
        emit('独立 MPC 实验目录：{}'.format(root))
        if args.command == 'demo':
            run_local(root, args.spdz_home, args.timeout)
        else:
            emit('已生成每个节点的独立包；仅把对应 server-id 目录复制给对应服务器。')
        return 0
    except KeyboardInterrupt:
        emit('MPC 实验已中止；不产生通过结论。')
        return 130
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print('MPC 错误：{}'.format(exc), file=sys.stderr)
        return 2
    finally:
        signal.signal(signal.SIGTERM, previous)


if __name__ == '__main__':
    raise SystemExit(main())
