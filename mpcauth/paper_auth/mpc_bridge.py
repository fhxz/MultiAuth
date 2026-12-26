"""Private, local stdin bridge to the native network MPC process."""

import json
from pathlib import Path
import subprocess
import threading

from .protocol import ProtocolError, decode_share

NATIVE_PROTOCOL = "paper-auth-qa-owned-input/v1"


class MPCBridge:
    def __init__(self, cluster, endpoint, binary, ca_file, cert_file, key_file, timeout):
        self.cluster, self.endpoint = cluster, endpoint
        self.binary = Path(binary).resolve()
        self.ca, self.cert, self.key = map(lambda p: str(Path(p).resolve()),
                                         (ca_file, cert_file, key_file))
        self.timeout = timeout
        self._lock = threading.Lock()
        self._process = None
        self._cancelled = False
        try:
            probe = subprocess.run([str(self.binary), "--describe"], capture_output=True,
                                   text=True, timeout=10, check=True)
            self.description = json.loads(probe.stdout)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            raise ProtocolError("cannot run MPC binary {}; build paper_auth_mpc_{} first".format(
                self.binary, cluster["server_count"])) from exc
        if (self.description.get("server_count") != cluster["server_count"]
                or self.description.get("protocol") != NATIVE_PROTOCOL
                or len(self.description.get("circuit_digest", "")) != 64):
            raise ProtocolError("MPC binary does not match configured participant count/protocol")

    def cancel(self):
        with self._lock:
            self._cancelled = True
            if self._process is not None and self._process.poll() is None:
                self._process.kill()

    def reset(self):
        with self._lock:
            self._cancelled = False

    def run(self, job_id, registration, candidate):
        shares = [decode_share(record[field], field).hex()
                  for record in (registration, candidate)
                  for field in ("question_hash_share_b64", "answer_hash_share_b64")]
        payload = {"job_id": job_id, "party": self.endpoint["server_index"],
                   "servers": self.cluster["servers"], "listen_host": self.endpoint["listen_host"],
                   "circuit_digest": self.description["circuit_digest"], "shares": shares,
                   "ca_file": self.ca, "cert_file": self.cert, "key_file": self.key}
        with self._lock:
            if self._cancelled:
                raise ProtocolError("MPC job cancelled before launch")
            process = subprocess.Popen([str(self.binary)], stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self._process = process
        try:
            stdout, stderr = process.communicate(json.dumps(payload) + "\n", timeout=self.timeout)
            if process.returncode != 0:
                # Do not expose backend diagnostic dumps to remote callers.
                raise ProtocolError("MPC process failed (exit {})".format(process.returncode))
            lines = [line[len("PAPER_AUTH_RESULT "):] for line in stdout.splitlines()
                     if line.startswith("PAPER_AUTH_RESULT ")]
            if len(lines) != 1:
                raise ProtocolError("missing or ambiguous MPC result")
            result = json.loads(lines[0])
            if (result.get("job_id") != job_id or type(result.get("accepted")) is not bool
                    or any(result.get(key) != self.description[key]
                           for key in ("protocol", "server_count", "circuit_digest"))):
                raise ProtocolError("MPC result binding mismatch")
            return result["accepted"], result.get("metrics")
        except subprocess.TimeoutExpired as exc:
            process.kill()
            process.communicate()
            raise ProtocolError("MPC execution timed out") from exc
        except (ValueError, OSError) as exc:
            raise ProtocolError("invalid MPC process response") from exc
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()
            with self._lock:
                self._process = None
