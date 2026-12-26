"""Summarize public prototype measurements without reading private shares/inbox."""

import argparse
from collections import defaultdict
import json
from pathlib import Path
import statistics
import subprocess

from tls_smpc.metrics import Recorder, native_metrics
from tls_smpc.native_backend import default_binary, write_new_json


def analyze(root, reference_node="node-3"):
    summary = json.loads((root/"summary.json").read_text())
    events = json.loads((root/"node-events.json").read_text())
    own = int(reference_node.split("-")[-1])-1
    if not 0 <= own < summary["parties"]:
        raise ValueError("reference node is outside this experiment")
    result = dict(schema="sms-prototype-analysis/v1", reference_node=reference_node,
                  timing_policy="client wall-clock totals; serial component sums from one reference node, never summed across parties",
                  stage_breakdown=[], native_groups=[])
    for sample in summary["samples"]:
        rows = [row for row in events if row["round_id"] == sample["round_id"]]
        parts = {}
        for row in rows:
            if row["results"][own]["status"] != "error":
                parts.update({k:v for k,v in row["results"][own]["metrics"].items()
                              if k.startswith(("experiment.", "prepared.")) and k.endswith(".seconds")})
        result["stage_breakdown"].append(dict(kind=sample["kind"], warmup=sample["warmup"],
            round_id=sample["round_id"], offline_seconds=sample["offline_seconds"], online_seconds=sample["online_seconds"],
            recipient_seconds=sample["recipient_seconds"], response_to_result_seconds=sample["response_to_result_seconds"],
            components=parts))
    measured = [s for s in result["stage_breakdown"] if s["kind"] == "authentication" and not s["warmup"]]
    keys = {k for row in measured for k in row["components"]}
    result["authentication_component_means"] = {k:statistics.mean(row["components"].get(k,0) for row in measured) for k in sorted(keys)}
    result["system_init_seconds"] = summary.get("system_init_seconds")
    result["runtime_mode"] = summary.get("runtime_mode", "fresh")
    result["system_init_node_metrics"] = [e["results"][own] for e in events if e["command"] == "initialize"]
    result["tls_setup_node_metrics"] = [e["results"][own]["metrics"] for e in events if e["command"] == "connect"]
    state = root/"deployment/nodes"/reference_node/"state"
    groups = defaultdict(list)
    plans = {}
    for directory in ("native-crypto", "native-aead", "native-prepared", "native-prepared-aead"):
        for path in (state/directory).glob("*/*/started.json"):
            start = json.loads(path.read_text())
            public = start["public"]
            operation = public["operation"]
            outcome = json.loads((path.parent/"result.json").read_text())
            crypto = "algorithm" in operation
            if "metrics" in outcome:
                metrics = outcome["metrics"]
            else:
                recorder = Recorder()
                native_metrics((path.parent/"native.stderr").read_text(), recorder)
                metrics = recorder.snapshot()
            if outcome["status"] != "completed" or metrics["emp.incomplete_jobs"]:
                raise ValueError("cannot summarize incomplete native measurements")
            if public["circuit_digest"] not in plans:
                plan = subprocess.run([str(default_binary(summary["parties"])), "--crypto-plan" if crypto else "--aead-plan"],
                    input=json.dumps(operation)+"\n", text=True, capture_output=True, check=True, timeout=30)
                plans[public["circuit_digest"]] = json.loads(plan.stdout)
            plan = plans[public["circuit_digest"]]
            if plan["circuit_digest"] != public["circuit_digest"]:
                raise ValueError("current binary differs from the measured circuit; use the matching build")
            algorithm = operation.get("algorithm", operation.get("mode"))
            label = bytes.fromhex(operation["label_hex"]).decode("ascii") if algorithm == "tls12-prf-sha256" else ""
            key = (directory, public["session"]["application"], algorithm, operation["data_bytes"], label)
            groups[key].append(dict(and_count=plan["and_count"], gate_count=plan["gate_count"],
                offline_seconds=metrics["emp.setup.seconds"]+metrics["emp.preprocess_independent.seconds"]+metrics["emp.preprocess_dependent.seconds"],
                online_seconds=metrics["emp.online.seconds"], sent_bytes=metrics["emp.transport.sent_bytes"]))
    for (directory, application, algorithm, size, label), values in sorted(groups.items()):
        result["native_groups"].append(dict(directory=directory, application=application, algorithm=algorithm,
            data_bytes=size, label=label, samples=len(values), **{k:statistics.mean(v[k] for v in values) for k in values[0]}))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--reference-node", default="node-3")
    args = parser.parse_args()
    result = analyze(args.directory, args.reference_node)
    write_new_json(args.directory/"analysis.json", result)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
