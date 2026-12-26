"""N-party P-256/MASCOT adapter, independent of the biometric application.

The runtime installation is read-only. Node state, compilation caches and private
runtime working directories are owned by tls_smpc. No gateway TLS is advertised.
"""

from dataclasses import dataclass
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from .metrics import CURRENT, measured, mascot_metrics

from .backend import TLSBackend
from .config import ClusterConfig, digest, fields, load_cluster, load_json, load_node
from .contracts import hex_digest
from .errors import BackendUnavailableError, ConfigurationError, ContractError, SessionAbortedError
from .key_exchange import KEX_PROTOCOL, GROUP, P, KeyExchangeRequest, KeyExchangeResult, validate_point
from .native_backend import NativeBackend, load_session, node_lock, write_new_json

PACKAGE = Path(__file__).resolve().parent
SOURCE = PACKAGE / "native/crypto/key_exchange/p256.mpc"
TRANSPORT_SCHEMA = "tls-smpc-mascot-transport/v1"
MAX_PARTIES = 16


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def tree_digest(root):
    return digest({str(p.relative_to(root)): sha256_file(p)
                   for p in sorted(Path(root).rglob("*")) if p.is_file()})


def runtime(home):
    home = Path(home).resolve()
    candidates = [home / "mascot-party.x"]
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists() and {"adx", "avx2", "bmi2", "aes", "pclmulqdq"} <= set(cpuinfo.read_text().split()):
        candidates.append(home / "bin/Linux-adx/mascot-party.x")
    candidates.append(home / "bin/Linux-amd64/mascot-party.x")
    binary = next((p for p in candidates if p.is_file() and os.access(p, os.X_OK)), None)
    if binary is None or not (home / "compile.py").is_file():
        raise ConfigurationError("MP-SPDZ 0.4.3 compiler and MASCOT executable required; pass --spdz-home")
    return home, binary


def compile_program(home, count, cache):
    if type(count) is not int or not 2 <= count <= MAX_PARTIES:
        raise ConfigurationError("ECDHE backend supports 2..16 participants")
    home, binary = runtime(home)
    compiler = {str(p.relative_to(home)): sha256_file(p)
                for p in sorted((home / "Compiler").rglob("*.py"))}
    compiler["compile.py"] = sha256_file(home / "compile.py")
    source = SOURCE.read_bytes()
    spec = dict(protocol=KEX_PROTOCOL, build_format="deterministic-v1", parties=count, prime=str(P),
                source=hashlib.sha256(source).hexdigest(),
                compiler=digest(compiler), runtime=sha256_file(binary))
    cache = Path(cache).resolve()
    cache.mkdir(parents=True, exist_ok=True, mode=0o700)
    build = cache / digest(spec)
    with (cache / (digest(spec) + ".lock")).open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not build.exists():
            with tempfile.TemporaryDirectory(prefix="compile-", dir=cache) as temporary:
                work = Path(temporary)
                env = dict(os.environ)
                env["PYTHONHASHSEED"] = "0"
                env["PYTHONDONTWRITEBYTECODE"] = "1"
                (work / "p256.mpc").write_bytes(source)
                # Optional project-local dependency; no changes to the runtime installation.
                env["PYTHONPATH"] = str(PACKAGE / "runtime/python") + os.pathsep + env.get("PYTHONPATH", "")
                try:
                    process = subprocess.run([sys.executable, str(home / "compile.py"), "-P", str(P),
                                              "p256.mpc", str(count)], cwd=work, env=env,
                                             capture_output=True, text=True, timeout=300)
                except (OSError, subprocess.TimeoutExpired) as exc:
                    raise ConfigurationError("P-256 MPC compilation failed or timed out") from exc
                if process.returncode:
                    raise ConfigurationError("P-256 compilation failed (requires gmpy2):\n" + process.stderr[-3000:])
                name = "p256-{}".format(count)
                schedule = work / "Programs/Schedules" / (name + ".sch")
                if not schedule.is_file():
                    raise ConfigurationError("missing P-256 MPC schedule")
                # MP-SPDZ 0.4.3 stores a diagnostic command line at line 6.
                # It is not executable code; normalize it for independent builds
                # in different installation directories. All executable bytes
                # and schedule/security fields remain part of the bound digest.
                lines = schedule.read_text().splitlines()
                if len(lines) < 9 or lines[6] != "p:" + str(P):
                    raise ConfigurationError("unsupported MP-SPDZ schedule format")
                lines[5] = "compile.py -P {} p256.mpc {}".format(P, count)
                schedule.write_text("\n".join(lines) + "\n")
                write_new_json(work / "build.json", dict(spec=spec, program=name,
                    programs_digest=tree_digest(work / "Programs")))
                (work / "compile.log").write_text(process.stdout + process.stderr)
                work.rename(build)
        saved = load_json(build / "build.json")
        if (saved.get("spec") != spec or saved.get("program") != "p256-{}".format(count)
                or saved.get("programs_digest") != tree_digest(build / "Programs")):
            raise ConfigurationError("P-256 compilation cache changed; use a fresh cache directory")
        return build, saved


@dataclass(frozen=True)
class MASCOTTransport:
    """Pinned P0..P(N-1) peer certificates, using cluster.mpc_port endpoints.

    Each node's separate credential directory contains ALL public P*.pem files
    and ONLY its own P*.key. Never deploy another participant's private key.
    """
    cluster: ClusterConfig
    certificate_sha256: tuple

    def __post_init__(self):
        if (not isinstance(self.cluster, ClusterConfig) or not 2 <= self.cluster.party_count <= MAX_PARTIES
                or type(self.certificate_sha256) is not tuple
                or len(self.certificate_sha256) != self.cluster.party_count):
            raise ConfigurationError("MASCOT transport requires 2..16 ordered certificate pins")
        for pin in self.certificate_sha256:
            hex_digest(pin, "certificate_sha256")
        if len(set(self.certificate_sha256)) != self.cluster.party_count:
            raise ConfigurationError("each MASCOT participant requires a distinct certificate")

    def to_dict(self):
        return dict(schema=TRANSPORT_SCHEMA, cluster_digest=self.cluster.cluster_digest,
                    certificates=[dict(participant_id=p.id, spdz_name="P{}".format(i), sha256=pin)
                                  for i, (p, pin) in enumerate(zip(self.cluster.participants, self.certificate_sha256))])

    @classmethod
    def from_dict(cls, value, cluster):
        fields(value, ("schema", "cluster_digest", "certificates"), "MASCOT transport")
        if not isinstance(value["certificates"], list):
            raise ConfigurationError("invalid MASCOT certificate list")
        for item in value["certificates"]:
            fields(item, ("participant_id", "spdz_name", "sha256"), "certificate")
        result = cls(cluster, tuple(item["sha256"] for item in value["certificates"]))
        if result.to_dict() != value:
            raise ConfigurationError("MASCOT certificate identities or cluster mismatch")
        return result

    def credentials(self, directory, party):
        directory = Path(directory).resolve()
        certs = []
        public_keys = set()
        try:
            for i, pin in enumerate(self.certificate_sha256):
                cert = (directory / ("P{}.pem".format(i))).read_bytes()
                if hashlib.sha256(cert).hexdigest() != pin:
                    raise ConfigurationError("MASCOT certificate pin mismatch")
                if re.fullmatch(rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\r?\n?", cert) is None:
                    raise ConfigurationError("MASCOT pin must identify exactly one PEM certificate")
                # The runtime trusts the peer certificate directory as a whole.
                # Therefore every pinned certificate MUST be a non-CA leaf with
                # exactly one identity; a CA or multi-SAN peer could impersonate
                # another party despite the trust-store fingerprint checks.
                report = subprocess.run(["openssl", "x509", "-noout", "-pubkey", "-ext",
                    "basicConstraints,subjectAltName,keyUsage"], input=cert, capture_output=True,
                    check=True, timeout=10).stdout.decode("ascii")
                for label, expected in (("Basic Constraints", "CA:FALSE"),
                                        ("Subject Alternative Name", "DNS:P{}".format(i)),
                                        ("Key Usage", "Digital Signature, Key Encipherment")):
                    match = re.search(r"X509v3 " + label + r":(?: critical)?\s*\n\s*([^\n]+)", report)
                    if match is None or match.group(1).strip() != expected:
                        raise ConfigurationError("MASCOT certificate must be a non-CA, single-identity P{} leaf".format(i))
                pubkey = re.search(r"-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----", report, re.S)
                if pubkey is None or pubkey.group(0) in public_keys:
                    raise ConfigurationError("MASCOT participants require distinct certificate public keys")
                public_keys.add(pubkey.group(0))
                certs.append(cert)
            key = (directory / ("P{}.key".format(party))).read_bytes()
        except (OSError, subprocess.SubprocessError, UnicodeError) as exc:
            raise ConfigurationError("missing MASCOT peer certificate or local private key") from exc
        return certs, key


def public_inputs(operation, job_id):
    x, y = validate_point(operation.server_public_key)
    numbers = (int.from_bytes(bytes.fromhex(job_id), "little"), x, y)
    return [((value >> shift) & ((1 << 64)-1)) for value in numbers for shift in (0, 64, 128, 192)]


def parse_result(stdout, code, operation, job_id):
    # Exit success is mandatory: MASCOT's deferred MAC checks can run AFTER output.
    if code != 0:
        raise SessionAbortedError("MASCOT ECDHE aborted (exit {})".format(code))
    def values(prefix, length):
        found = [line[len(prefix):] for line in stdout.splitlines() if line.startswith(prefix)]
        if len(found) != length or any(re.fullmatch(r"[0-9]{1,3}", x) is None or int(x) > 255 for x in found):
            raise SessionAbortedError("missing, ambiguous or invalid ECDHE output")
        return bytes(map(int, found))
    if stdout.splitlines().count("KEX_DONE=1") != 1 or values("KEX_BIND=", 32).hex() != job_id:
        raise SessionAbortedError("ECDHE result binding mismatch")
    result = KeyExchangeResult(operation.operation_id, operation.participant_id,
                               b"\x04" + values("KEX_PUBLIC=", 64), values("KEX_SHARE=", 32))
    try:
        return result.validate_for(operation)
    except ContractError as exc:
        raise SessionAbortedError("invalid ECDHE result") from exc


class MASCOTKeyExchangeBackend(TLSBackend):
    def __init__(self, spdz_home, cache_dir=None):
        self.home, self.binary = runtime(spdz_home)
        self.cache = Path(cache_dir or PACKAGE / "runtime/kex-builds").resolve()
        self._lock = threading.Lock()
        self._process = None
        self._running = False
        self._cancelled = False

    def capabilities(self):
        raise BackendUnavailableError("ECDHE primitive is available; gateway TLS handshake is not implemented")

    def open_session(self, request, local):
        raise BackendUnavailableError("ECDHE alone cannot establish a TLS session")

    def describe(self):
        return dict(protocol=KEX_PROTOCOL, group=GROUP, min_parties=2, max_parties=MAX_PARTIES,
                    participation="all", transport=TRANSPORT_SCHEMA, tls_session_available=False)

    def cancel(self):
        with self._lock:
            self._cancelled = True
            if self._process is not None:
                NativeBackend._kill(self._process)

    def plan(self, count):
        return compile_program(self.home, count, self.cache)[1]

    def exchange(self, session, local, transport, credential_dir, operation):
        local.validate_for(session.cluster)
        if local.listen_host != "0.0.0.0":
            raise ConfigurationError("MP-SPDZ 0.4.3 binds all IPv4 interfaces; set listen_host explicitly to 0.0.0.0")
        if not isinstance(operation, KeyExchangeRequest):
            raise ContractError("expected a KeyExchangeRequest")
        operation.validate_for(session, local.participant_id)
        if not isinstance(transport, MASCOTTransport) or transport.cluster != session.cluster:
            raise ConfigurationError("ECDHE transport belongs to another cluster")
        party = session.cluster.participant(local.participant_id).index - 1
        certs, key = transport.credentials(credential_dir, party)
        with self._lock:
            if self._running:
                raise ContractError("key exchange backend is busy")
            if self._cancelled:
                raise SessionAbortedError("backend cancelled; create a new instance")
            self._running = True
        try:
            build, plan = measured("mascot.compile_or_cache", compile_program, self.home, session.cluster.party_count, self.cache)
            public = dict(session=session.to_dict(), operation=operation.public_descriptor(),
                          transport=transport.to_dict(), plan=plan)
            job_id = digest(public)
            with node_lock(local) as state:
                root = state / "key-exchange"
                contexts = root / "contexts"
                contexts.mkdir(parents=True, exist_ok=True, mode=0o700)
                run = root / "sessions" / session.session_id / str(operation.sequence)
                if run.exists() or (contexts / (operation.context_id + ".json")).exists():
                    raise ContractError("ECDHE sequence or ephemeral context has already been consumed")
                with self._lock:
                    if self._cancelled:
                        raise SessionAbortedError("backend cancelled before ECDHE")
                run.mkdir(parents=True, mode=0o700)
                # Persist before networking. Abort/crash NEVER makes a context reusable.
                write_new_json(contexts / (operation.context_id + ".json"),
                               dict(job_id=job_id, session_id=session.session_id, status="consumed"))
                write_new_json(run / "job.json", public)
                status = dict(job_id=job_id, operation_id=operation.operation_id, status="aborted")
                try:
                    with tempfile.TemporaryDirectory(prefix="private-", dir=run) as temporary:
                        work = Path(temporary)
                        data = work / "Player-Data"
                        data.mkdir(mode=0o700)
                        shutil.copytree(build / "Programs", work / "Programs")
                        # Detect accidental cache changes between planning and copying.
                        if tree_digest(work / "Programs") != plan["programs_digest"]:
                            raise ConfigurationError("MPC program changed during launch")
                        for i, cert in enumerate(certs):
                            (data / ("P{}.pem".format(i))).write_bytes(cert)
                        private_key = data / ("P{}.key".format(party))
                        fd = os.open(private_key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                        with os.fdopen(fd, "wb") as output:
                            output.write(key)
                        subprocess.run(["openssl", "rehash", str(data)], check=True, capture_output=True, timeout=10)
                        hosts = work / "hosts.txt"
                        hosts.write_text("".join("{}:{}\n".format(p.host, p.mpc_port) for p in session.cluster.participants))
                        (data / ("Input-P{}-0".format(party))).write_text(" ".join(map(str, public_inputs(operation, job_id))) + "\n")
                        command = [str(self.binary), "-N", str(session.cluster.party_count), "-p", str(party),
                                   "-ip", str(hosts), "-P", str(P), "-S", "40", "-e", "-d", "-b", "8192",
                                   "-B", "5", "-OF", ".", "--options", "no_memory_output", plan["program"]]
                        recorder = CURRENT.get()
                        if recorder is not None:
                            command.insert(1, "-v")
                        process_start = time.perf_counter()
                        with self._lock:
                            if self._cancelled:
                                raise SessionAbortedError("backend cancelled before ECDHE launch")
                            self._process = subprocess.Popen(command, cwd=work, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
                            process = self._process
                        try:
                            stdout, _stderr = process.communicate(timeout=session.timeout_seconds)
                            if recorder is not None:
                                try:
                                    mascot_metrics(_stderr, recorder)
                                except (ValueError, TypeError):
                                    recorder.add("metrics.errors", 1)
                        except subprocess.TimeoutExpired as exc:
                            raise SessionAbortedError("ECDHE computation timed out; context consumed") from exc
                        finally:
                            if recorder is not None:
                                recorder.add("mascot.process.seconds", time.perf_counter()-process_start)
                                recorder.add("mascot.jobs", 1)
                            NativeBackend._kill(process)
                            process.communicate()
                            with self._lock:
                                self._process = None
                        with self._lock:
                            if self._cancelled:
                                raise SessionAbortedError("ECDHE cancelled; context consumed")
                        result = parse_result(stdout, process.returncode, operation, job_id)
                        status.update(status="completed", client_public_key=result.client_public_key.hex())
                        return result
                finally:
                    # Deliberately no secret shares or raw process output in persistent logs.
                    write_new_json(run / "result.json", status)
        finally:
            with self._lock:
                self._running = False


def load_operation(path, session, participant_id):
    value = load_json(path)
    fields(value, ("protocol", "session_id", "sequence", "context_id", "group", "server_public_key",
                   "transcript_digest", "output"), "key exchange operation")
    try:
        point = bytes.fromhex(value["server_public_key"])
    except (ValueError, TypeError) as exc:
        raise ContractError("invalid server point encoding") from exc
    operation = KeyExchangeRequest(value["session_id"], participant_id, value["sequence"], value["context_id"],
                                   point, value["transcript_digest"], value["group"])
    if operation.public_descriptor() != value:
        raise ContractError("noncanonical key exchange operation")
    return operation.validate_for(session, participant_id)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run this node's P-256 ECDHE primitive (no gateway TLS)")
    for name in ("cluster", "session", "node", "transport", "credentials", "operation", "spdz-home", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--cache-dir", type=Path)
    args = parser.parse_args(argv)
    backend = None
    try:
        if args.output.exists():
            raise ConfigurationError("output already exists; use a new private output path")
        cluster = load_cluster(args.cluster)
        session = load_session(args.session, cluster)
        local = load_node(args.node, cluster)
        transport = MASCOTTransport.from_dict(load_json(args.transport), cluster)
        operation = load_operation(args.operation, session, local.participant_id)
        backend = MASCOTKeyExchangeBackend(args.spdz_home, args.cache_dir)
        result = backend.exchange(session, local, transport, args.credentials, operation)
        write_new_json(args.output, dict(protocol=KEX_PROTOCOL, operation_id=result.operation_id,
            participant_id=result.participant_id, client_public_key=result.client_public_key.hex(),
            premaster_share=result.premaster_share.hex()))
        print(json.dumps(dict(status="completed", participant_id=result.participant_id,
                              client_public_key=result.client_public_key.hex(), tls_session_available=False)))
        return 0
    except (ValueError, OSError, subprocess.SubprocessError, SessionAbortedError) as exc:
        print("key exchange error: " + str(exc), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    finally:
        if backend is not None:
            backend.cancel()


if __name__ == "__main__":
    raise SystemExit(main())
