"""Opt-in numeric-only experiment measurements, separate from protocol outputs."""

from contextvars import ContextVar
from contextlib import contextmanager
import math
import re
import threading
import time

CURRENT = ContextVar("tls_smpc_measurements", default=None)
NATIVE_PREFIX = "TLS_SMPC_METRIC "


class Recorder:
    def __init__(self):
        self.values = {}
        self.lock = threading.Lock()

    def add(self, name, value):
        if not re.fullmatch(r"[a-z][a-z0-9_.]{0,95}", name):
            raise ValueError("invalid metric name")
        if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
            raise ValueError("invalid numeric measurement")
        with self.lock:
            self.values[name] = self.values.get(name, 0)+value

    def snapshot(self):
        with self.lock:
            return dict(self.values)


@contextmanager
def recording(recorder):
    token = CURRENT.set(recorder)
    try:
        yield recorder
    finally:
        CURRENT.reset(token)


def measured(name, function, *args, **kwargs):
    recorder = CURRENT.get()
    if recorder is None:
        return function(*args, **kwargs)
    start = time.perf_counter()
    try:
        return function(*args, **kwargs)
    finally:
        recorder.add(name+".seconds", time.perf_counter()-start)
        recorder.add(name+".calls", 1)


def native_metrics(text, recorder):
    import json
    allowed = {"transport", "setup", "preprocess_independent", "preprocess_dependent", "online"}
    optional = {"setup_ot", "setup_buffers", "independent_triples", "independent_bits", "independent_check", "garbled_tables"}
    found = set()
    markers = text.splitlines().count("TLS_SMPC_PHASE_BARRIERS v1")
    if markers > 1:
        raise ValueError("duplicate phase barrier marker")
    recorder.add("emp.phase_barrier_jobs", markers)
    for line in text.splitlines():
        if not line.startswith(NATIVE_PREFIX):
            continue
        value = json.loads(line[len(NATIVE_PREFIX):])
        if (not isinstance(value, dict) or set(value) != {"phase", "seconds", "sent_bytes"}
                or value["phase"] not in allowed | optional or value["phase"] in found):
            raise ValueError("invalid native measurement")
        phase = value["phase"]
        recorder.add("emp."+phase+".seconds", value["seconds"])
        recorder.add("emp."+phase+".sent_bytes", value["sent_bytes"])
        found.add(phase)
    recorder.add("emp.measured_jobs", int(allowed <= found))
    recorder.add("emp.incomplete_jobs", int(not allowed <= found))


def mascot_metrics(text, recorder):
    """Only whitelisted numbers; never retain raw MASCOT stdout/private output."""
    number = r"([0-9]+(?:\.[0-9]*)?(?:[eE][+-]?[0-9]+)?)"
    total = re.findall(r"^Data sent = "+number+r" MB in ~[0-9]+ rounds \(party", text, re.M)
    if len(total) == 1:
        recorder.add("mascot.sent_bytes_reported", float(total[0])*1e6)
    pattern = r"Spent "+number+r" seconds(?: \([^\n]*?\))? on the online phase and "+number+r" seconds(?: \([^\n]*?\))? on the preprocessing/offline phase\."
    phases = re.findall(pattern, text)
    if len(phases) == 1:
        recorder.add("mascot.online.seconds", float(phases[0][0]))
        recorder.add("mascot.preprocess.seconds", float(phases[0][1]))
    recorder.add("mascot.measured_jobs", int(len(total) == 1 and len(phases) == 1))
    recorder.add("mascot.incomplete_jobs", int(len(total) != 1 or len(phases) != 1))
