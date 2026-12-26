"""Host memory guard for co-located netem offline generators (Linux)."""
import json
from pathlib import Path
import time


def memory_fields(path):
    values = {}
    for line in path.read_text().splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[2] == "kB":
            values[fields[0].rstrip(":")] = int(fields[1])
    return values


class OfflineMonitor:
    def __init__(self, output, workdirs, round_id, reserve_mib):
        self.workdirs = workdirs
        self.path = output / f"{round_id}-resources.jsonl"
        self.reserve_kib = reserve_mib * 1024
        self.start = time.monotonic()
        self.low_since = None
        self.next_sample = self.start
        self.peak_kib = 0
        self.offsets = {}
        self.stages = {}
        self.refills = {}

    def sample(self):
        now = time.monotonic()
        if now < self.next_sample:
            return
        self.next_sample = now + 0.5
        host = memory_fields(Path("/proc/meminfo"))
        nodes = {}
        for name, work in self.workdirs.items():
            rss = 0
            try:
                pid = int((work / "generator.pid").read_text())
                rss = memory_fields(Path(f"/proc/{pid}/status")).get("VmRSS", 0)
            except (FileNotFoundError, ProcessLookupError, ValueError):
                pass
            try:
                with (work / "offline.log").open("rb") as log:
                    log.seek(self.offsets.get(name, 0))
                    for line in log:
                        if not line.endswith(b"\n"):
                            break
                        self.offsets[name] = log.tell()
                        if line.startswith(b"BIO_ENTER "):
                            self.stages[name] = line[10:].decode().strip()
                        elif line.startswith(b"BIO_DABIT_BATCH "):
                            self.refills[name] = self.refills.get(name, 0) + 1
            except FileNotFoundError:
                pass
            nodes[name] = dict(rss_kib=rss, stage=self.stages.get(name, "startup"),
                               completed_refills=self.refills.get(name, 0))
        total = sum(node["rss_kib"] for node in nodes.values())
        self.peak_kib = max(total, self.peak_kib)
        available = host["MemAvailable"]
        self.low_since = (self.low_since or now) if available < self.reserve_kib else None
        stop = available < self.reserve_kib // 2 or (self.low_since is not None and now - self.low_since >= 1)
        row = dict(elapsed_s=round(now-self.start, 3), available_kib=available, swap_free_kib=host["SwapFree"],
                   rss_kib=total, peak_sampled_rss_kib=self.peak_kib, stop=stop, nodes=nodes)
        with self.path.open("a") as stream:
            print(json.dumps(row), file=stream)
        if stop:
            raise MemoryError(f"offline memory guard: {available // 1024} MiB available; see {self.path}")
