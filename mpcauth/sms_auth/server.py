"""One independent SMS experiment node with a mutually authenticated RPC listener."""

import argparse
import json
from pathlib import Path
import signal
import socketserver
import ssl
import sys
import threading
import secrets
import time
from dataclasses import replace
from tls_smpc.metrics import Recorder, recording, measured

from tls_smpc.key_exchange_demo import default_spdz_home
from tls_smpc.native_backend import write_new_json
from tls_smpc.prepared_session import PreparedTLSSession
from .config import CLIENT_NAME, NodeBundle
from .gateway import backend_for, probe
from . import protocol
from .storage import Store
from .challenge import ChallengeBackend, ChallengePreprocessing, ChallengeRound
from .delivery import (DeliveryBackend, VerificationBackend, delivery_session,
                       tls_preparation_summary)


class Node:
    def __init__(self, bundle, spdz_home, metrics_dir=None):
        self.bundle, self.spdz_home = bundle, spdz_home
        self.store = Store(bundle.store_dir, bundle.deployment, bundle.local.participant_id)
        self.store.acquire()
        self.lock = threading.Lock()
        self.backend_lock = threading.Lock()
        self.backend = None
        self.prepared_challenge = None
        self.prepared_tls = None
        self.stopping = False
        self.metrics_dir = Path(metrics_dir) if metrics_dir is not None else None
        if self.metrics_dir is not None:
            self.metrics_dir.mkdir(parents=True, mode=0o700, exist_ok=True)

    def cancel(self):
        with self.backend_lock:
            self.stopping = True
            if self.backend is not None:
                self.backend.cancel()
            if self.prepared_challenge is not None:
                self.prepared_challenge.cancel()
                self.prepared_challenge = None
            if self.prepared_tls is not None:
                self.prepared_tls.cancel()
                self.prepared_tls = None

    def _prepare_tls(self, request):
        reply = lambda status, details: protocol.response(request, self.bundle.local.participant_id, status, details)
        if not self.lock.acquire(blocking=False):
            return reply("busy", dict(code="node_busy"))
        try:
            round_id = request["round_id"]
            if (self.store.root/"rounds"/round_id).exists():
                raise ValueError("round already started")
            parent = self.store.root/"tls-preparations"
            parent.mkdir(mode=0o700, exist_ok=True)
            run = parent/round_id
            run.mkdir(mode=0o700)
            write_new_json(run/"started.json", request)
            with self.backend_lock:
                if self.stopping:
                    raise ValueError("node stopped")
                if self.prepared_tls is not None:
                    if self.prepared_tls.state != "ABORTED":
                        raise ValueError("one TLS preparation already retained")
                    self.prepared_tls = None
                self.backend = PreparedTLSSession(
                    delivery_session(self.bundle.deployment, request["username"], round_id),
                    self.bundle.local, measured("sms.backend_init", backend_for, self.bundle, self.spdz_home))
                active = self.backend
            measured("sms.offline_tls_handshake", active.prepare)
            value = tls_preparation_summary(self.bundle.deployment, request["username"], round_id)
            with self.backend_lock:
                if self.stopping:
                    raise ValueError("node stopped during TLS preparation")
                active.require_ready(active.request)
                result = reply("tls_ready", dict(tls_preparation=value))
                write_new_json(run/"result.json", result)
                self.prepared_tls, self.backend = active, None
            return result
        except Exception:
            return reply("error", dict(code="tls_preparation_failed_or_consumed"))
        finally:
            with self.backend_lock:
                if self.backend is not None:
                    self.backend.cancel()
                    self.backend = None
            self.lock.release()

    def dispatch(self, request):
        protocol.validate_request(request, self.bundle.deployment)
        if self.metrics_dir is None:
            return self._dispatch(request)
        recorder = Recorder()
        status = "exception"
        started = time.perf_counter()
        try:
            with recording(recorder):
                result = self._dispatch(request)
            status = result["status"]
            return result
        finally:
            recorder.add("rpc.handler.seconds", time.perf_counter()-started)
            # Separate from authentication state and RPC responses. Never copy request inputs.
            write_new_json(self.metrics_dir/(secrets.token_hex(16)+".json"), dict(schema="sms-node-metrics/v1",
                participant_id=self.bundle.local.participant_id, deployment_digest=self.bundle.deployment.binding,
                round_id=request["round_id"], operation=request["operation"], status=status, metrics=recorder.snapshot()))

    def _dispatch(self, request):
        request = protocol.validate_request(request, self.bundle.deployment)
        reply = lambda status, details: protocol.response(request, self.bundle.local.participant_id, status, details)
        if request["operation"] == "prepare_tls":
            return self._prepare_tls(request)
        if request["operation"] == "register":
            if not self.lock.acquire(blocking=False):
                return reply("busy", dict(code="node_busy"))
            try:
                if self.stopping:
                    raise ValueError("node stopping")
                profile = self.store.register(request["username"], request["round_id"], request["phone_share"])
                return reply("registration_pending", dict(profile=profile.public_summary()))
            except Exception:
                return reply("error", dict(code="registration_failed_or_user_exists"))
            finally:
                self.lock.release()
        try:
            profile = self.store.load(request["username"])
        except Exception:
            return reply("error", dict(code="profile_unavailable"))
        if request["operation"] == "inspect":
            return reply("provisioned", profile.public_summary())
        if not self.lock.acquire(blocking=False):
            return reply("busy", dict(code="node_busy"))
        result_path = timer = None
        verification_claimed = False
        try:
            # A failed preflight consumes the round too; callers must use a fresh nonce.
            operation = request["operation"]
            if profile.profile_status == "pending_registration" and operation == "probe_tls":
                raise ValueError("pending registration cannot run authentication probes")
            private = None
            if operation == "prepare_challenge":
                if self.prepared_challenge is not None or (self.store.root/"rounds"/request["round_id"]).exists():
                    raise ValueError("preparation unavailable or round used")
                parent = self.store.root/"preprocessing"
                parent.mkdir(mode=0o700, exist_ok=True)
                run = parent/request["round_id"]
                run.mkdir(mode=0o700)
                write_new_json(run/"started.json", request)
                result_path = run/"result.json"
            elif operation in ("deliver_challenge", "verify_response"):
                private = self.store.load_challenge(request["round_id"])
                if private.round.username != request["username"]:
                    raise ValueError("challenge round belongs to another user")
                if operation == "verify_response":
                    self.store.require_delivery(private)
                result_path = self.store.reserve_action(request)
                verification_claimed = operation == "verify_response"
            else:
                result_path = self.store.reserve(request)/"result.json"
            with self.backend_lock:
                if self.stopping:
                    raise RuntimeError("node is stopping")
                if operation in ("begin_challenge", "begin_prepared_challenge"):
                    expected_tls = delivery_session(self.bundle.deployment, profile.username, request["round_id"])
                    # New enrollments always require a real offline TLS connection.
                    # v1 dealer profiles retain the explicit legacy experiment path.
                    if (profile.profile_status != "experiment_preprovisioned" or
                            (self.store.root/"tls-preparations"/request["round_id"]).exists()):
                        if self.prepared_tls is None:
                            raise ValueError("TLS must be prepared before online authentication")
                        self.prepared_tls.require_ready(expected_tls)
                        write_new_json(result_path.parent/"prepared-tls.json", dict(session_id=expected_tls.session_id))
                if operation == "begin_challenge":
                    self.backend = ChallengeBackend(self.bundle)
                elif operation == "prepare_challenge":
                    self.backend = ChallengePreprocessing(self.bundle,
                        ChallengeRound.for_profile(self.bundle.deployment, profile, request["round_id"]))
                elif operation == "begin_prepared_challenge":
                    batch = self.prepared_challenge
                    expected = ChallengeRound.for_profile(self.bundle.deployment, profile, request["round_id"])
                    if batch is None or batch.round != expected:
                        raise ValueError("no matching ready preprocessing; no live fallback")
                    self.prepared_challenge = None
                    try:
                        self.backend = ChallengeBackend(self.bundle, prepared=batch.handles)
                    except BaseException:
                        batch.cancel()
                        raise
                elif operation == "deliver_challenge":
                    if (result_path.parent/"prepared-tls.json").exists():
                        if self.prepared_tls is None:
                            raise ValueError("prepared TLS unavailable; no live handshake fallback")
                        batch, self.prepared_tls = self.prepared_tls, None
                        connection = measured("sms.prepared_tls_take", batch.take,
                            delivery_session(self.bundle.deployment, profile.username, request["round_id"]))
                        try:
                            self.backend = measured("sms.backend_init", DeliveryBackend, self.bundle, self.spdz_home, connection)
                        except BaseException:
                            connection.abort("delivery_backend_failed")
                            raise
                    else:
                        self.backend = measured("sms.backend_init", DeliveryBackend, self.bundle, self.spdz_home)
                elif operation == "verify_response":
                    self.backend = VerificationBackend(self.bundle)
                else:
                    self.backend = backend_for(self.bundle, self.spdz_home)
                active = self.backend
            expired = threading.Event()
            def expire():
                expired.set()
                active.cancel()
            timer = threading.Timer(self.bundle.deployment.timeout_seconds, expire)
            timer.daemon = True
            timer.start()
            if operation == "prepare_challenge":
                value = measured("sms.offline_prepare", active.prepare)
                status, key = "preprocessing_ready", "preparation"
            elif operation in ("begin_challenge", "begin_prepared_challenge"):
                value = measured("sms.challenge", active.prepare, profile, request["round_id"], self.store.save_challenge)
                status, key = "awaiting_response", "challenge"
            elif operation == "deliver_challenge":
                value = active.deliver(profile, private)
                status, key = "delivered", "delivery"
            elif operation == "verify_response":
                value = measured("sms.verification", active.verify, private, bytes.fromhex(request["response_hex"]))
                status, key = ("authenticated" if value["accepted"] else "rejected"), "verification"
                if value["accepted"] and profile.profile_status == "pending_registration":
                    status = "registered"
            else:
                value = probe(self.bundle, profile, request["round_id"], active)
                status, key = "tls_probe_completed", "probe"
            # Settle a concurrently firing timeout before publishing usable state.
            timer.cancel()
            timer.join()
            timer = None
            if expired.is_set():
                raise TimeoutError("SMS collective operation deadline elapsed")
            reply_profile = replace(profile, profile_status="registered") if status == "registered" else profile
            result = reply(status, dict(profile=reply_profile.public_summary(), **{key: value}))
            write_new_json(result_path, result)
            if status == "registered":
                self.store.confirm_registration(profile, request["round_id"])
            if operation == "prepare_challenge":
                with self.backend_lock:
                    if self.stopping:
                        raise ValueError("node stopped after preparation")
                    self.prepared_challenge = active
                    self.backend = None
            return result
        except Exception:
            result = reply("error", dict(code="collective_failed_or_round_consumed"))
            if result_path is not None and not result_path.exists():
                try:
                    write_new_json(result_path, result)
                except OSError:
                    pass
            return result
        finally:
            if timer is not None:
                timer.cancel()
                timer.join()
            with self.backend_lock:
                if self.backend is not None:
                    self.backend.cancel()
                    self.backend = None
            if verification_claimed:
                try:
                    self.store.discard_challenge(request["round_id"])
                except OSError:
                    pass
            self.lock.release()


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(10)
            with self.server.context.wrap_socket(self.request, server_side=True) as connection:
                names = [name for kind, name in connection.getpeercert().get("subjectAltName", ()) if kind == "DNS"]
                if names != [CLIENT_NAME]:
                    return
                request = protocol.receive(connection)
                result = self.server.node.dispatch(request)
                connection.settimeout(10)
                protocol.send(connection, result)
        except Exception:
            # Malformed/unauthorized messages are closed without echoing secret-bearing input.
            return


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = False
    block_on_close = True

    def __init__(self, node):
        self.node = node
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.verify_mode = ssl.CERT_REQUIRED
        self.context.load_verify_locations(cafile=node.bundle.client_ca_file)
        self.context.load_cert_chain(node.bundle.local.cert_file, node.bundle.local.key_file)
        super().__init__((node.bundle.local.listen_host,
            node.bundle.deployment.service_port(node.bundle.local.participant_id)), Handler)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Independent node for the simulated SMS authentication experiment")
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--spdz-home", type=Path, default=default_spdz_home())
    parser.add_argument("--metrics-dir", type=Path, help="optional numeric-only local experiment telemetry")
    args = parser.parse_args(argv)
    node = server = None
    try:
        node = Node(NodeBundle(args.config), args.spdz_home, args.metrics_dir)
        server = Server(node)
        def shutdown(*_):
            node.cancel()
            threading.Thread(target=server.shutdown, daemon=True).start()
        for signum in (signal.SIGINT, signal.SIGTERM):
            signal.signal(signum, shutdown)
        print(json.dumps(dict(service="sms-auth-node", status="listening",
            participant_id=node.bundle.local.participant_id, port=server.server_address[1])), flush=True)
        server.serve_forever(poll_interval=0.2)
        return 0
    except Exception as exc:
        print("SMS node failed ({})".format(type(exc).__name__), file=sys.stderr)
        return 2
    finally:
        if node is not None:
            node.cancel()
        if server is not None:
            server.server_close()
        if node is not None:
            node.store.close()


if __name__ == "__main__":
    raise SystemExit(main())
