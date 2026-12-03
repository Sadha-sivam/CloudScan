"""Regenerate iam/cloudscan-readonly-policy.json from the collector's allow-list (the single source of truth)."""
import json
from pathlib import Path

from cloudscan.collectors.aws import ALLOWED_OPERATIONS, iam_action

actions = sorted({a for svc, ops in ALLOWED_OPERATIONS.items() for op in ops if (a := iam_action(svc, op))})
policy = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "CloudScanReadOnly", "Effect": "Allow", "Action": actions, "Resource": "*"}],
}
out = Path(__file__).resolve().parents[1] / "iam" / "cloudscan-readonly-policy.json"
out.write_text(json.dumps(policy, indent=2) + "\n")
print(f"wrote {out} ({len(actions)} actions)")
