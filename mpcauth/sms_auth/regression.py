"""One entry point for existing SMS regression suites; no synthetic authentication fallback."""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import time
from tls_smpc.native_backend import write_new_json
from .demo import PROJECT

SUITES = {
    "offline": ["sms_auth.tests.test_sms.OfflineTests", "sms_auth.tests.test_challenge.ChallengeContractTests",
        "sms_auth.tests.test_delivery.CodecTests", "sms_auth.tests.test_benchmark.MeasurementTests",
        "sms_auth.tests.test_stages.StageContractTests",
        "tls_smpc.tests.test_prepared_session.PreparedSessionTests",
        "tls_smpc.tests.test_private_crypto.PrivateContractTests"],
    "network": ["test_services.tests.test_gateway", "sms_auth.tests.test_sms.NetworkTests"],
    "native": ["tls_smpc.tests.test_private_crypto.PrivateIntegrationTests", "sms_auth.tests.test_challenge.ChallengeIntegrationTests"],
    "delivery": ["sms_auth.tests.test_delivery.DeliveryIntegrationTests"],
    "preprocessing": ["tls_smpc.tests.test_preprocessing.PreparedIntegrationTests"],
}


def main(argv=None):
    parser = argparse.ArgumentParser(description="SMS regression matrix; native/delivery suites take several minutes")
    parser.add_argument("--suite", choices=(*SUITES, "all"), default="offline")
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        args.output_dir.mkdir(parents=True, mode=0o700, exist_ok=False)
        env = dict(os.environ)
        env.update(SMS_AUTH_NETWORK_TESTS="1", TLS_SMPC_NATIVE_INTEGRATION="1", SMS_AUTH_NATIVE_TESTS="1", SMS_AUTH_DELIVERY_TESTS="1")
        results = []
        for suite in SUITES if args.suite == "all" else [args.suite]:
            print("Running SMS regression: "+suite, flush=True)
            started = time.perf_counter()
            fd = os.open(args.output_dir/(suite+".log"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as log:
                result = subprocess.run([sys.executable, "-m", "unittest", *SUITES[suite], "-v"], cwd=PROJECT,
                    env=env, stdout=log, stderr=subprocess.STDOUT)
            item = dict(suite=suite, exit_code=result.returncode, seconds=time.perf_counter()-started)
            results.append(item)
            write_new_json(args.output_dir/(suite+".json"), item)
        write_new_json(args.output_dir/"summary.json", dict(schema="sms-regression/v1", suites=results,
            passed=all(r["exit_code"] == 0 for r in results)))
        return 0 if all(r["exit_code"] == 0 for r in results) else 2
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print("SMS regression failed ({})".format(type(exc).__name__), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
