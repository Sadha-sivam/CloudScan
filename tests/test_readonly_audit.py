"""Static audit: no boto3 call in the source may be a write/mutating operation."""

import ast
import re
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "cloudscan"
# The only mutating-looking call is sts assume_role, which obtains temporary credentials for the scan role.
ALLOWED_EXCEPTIONS = {("aws.py", "assume_role")}


def _calls(path: Path):
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            yield node.func.attr, node.lineno


def test_no_mutating_boto3_calls_in_the_aws_collector():
    """aws.py is the only module allowed to import boto3 (see the import audit below), so it is the only one scanned."""
    offenders = [f"{a} (line {n})" for f in ("aws.py", "aws_services.py") for a, n in _calls(SRC / "collectors" / f)
                 if re.match(r"^(create|delete|put|update|attach|detach|modify|remove|authorize|revoke|terminate|run|start|stop|"
                             r"enable|disable|tag|untag|reset|rotate|upload|copy|associate|disassociate|invoke|publish|send|"
                             r"deactivate|activate|change|import|register|deregister|restore|cancel)_", a)
                 or a in {"assume_role"} - {x for _, x in ALLOWED_EXCEPTIONS}]
    assert offenders == []
    assert "assume_role" in {a for a, _ in _calls(SRC / "collectors" / "aws.py")}


def test_only_one_sts_mutation_exists_and_it_is_assume_role():
    hits = [(p.name, a) for p in SRC.rglob("*.py") for a, _ in _calls(p) if a == "assume_role"]
    assert hits == [("aws.py", "assume_role")]


def test_boto3_clients_are_only_created_through_read_only_wrapper():
    text = (SRC / "collectors" / "aws.py").read_text()
    assert text.count(".client(") == 2  # the STS client for assume-role and the wrapped factory in _client
    assert "ReadOnlyClient(raw, service, self._ops, self._stats)" in text
    assert "import boto3" not in (SRC / "collectors" / "aws_services.py").read_text()
    importers = []
    for p in SRC.rglob("*.py"):
        for node in ast.walk(ast.parse(p.read_text())):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""] if isinstance(node, ast.ImportFrom) else []
            if any(n.split(".")[0] in ("boto3", "botocore") for n in names):
                importers.append(p.name)
    assert set(importers) == {"aws.py"}


def test_no_hardcoded_credentials_in_source_or_data():
    secret_like = re.compile(r"(?i)aws_secret_access_key\s*=\s*['\"][A-Za-z0-9/+=]{30,}|AKIA[A-Z0-9]{16}\b|-----BEGIN [A-Z ]*PRIVATE KEY")
    for path in list(SRC.rglob("*.py")) + list(SRC.rglob("*.json")):
        text = path.read_text()
        for m in secret_like.finditer(text):
            # the mock datasets use obviously fake IDs with the word EXAMPLE inside
            assert "EXAMPLE" in m.group(0), f"possible credential in {path}: {m.group(0)[:20]}"


def test_iam_policy_file_matches_allow_list_exactly():
    import json

    from cloudscan.collectors.aws import ALLOWED_OPERATIONS

    doc = json.loads((SRC.parents[1] / "iam" / "cloudscan-readonly-policy.json").read_text())
    granted = {a for st in doc["Statement"] for a in (st["Action"] if isinstance(st["Action"], list) else [st["Action"]])}
    from cloudscan.collectors.aws import iam_action

    needed = {a for svc, ops in ALLOWED_OPERATIONS.items() for op in ops if (a := iam_action(svc, op))}
    assert needed <= granted, f"policy missing: {sorted(needed - granted)}"
    assert granted <= needed, f"policy grants more than the scanner uses: {sorted(granted - needed)}"
    assert all(st["Effect"] == "Allow" for st in doc["Statement"])


def test_every_allowed_operation_exists_in_botocore_and_is_read_only():
    import boto3

    from cloudscan.collectors.aws import ALLOWED_OPERATIONS

    sess = boto3.Session(aws_access_key_id="x", aws_secret_access_key="y", region_name="us-east-1")
    for svc, ops in ALLOWED_OPERATIONS.items():
        client = sess.client(svc)
        real = set(client.meta.service_model.operation_names)
        for op in ops:
            assert op in real, f"{svc}.{op} is not a real botocore operation (typo?)"
            assert op.startswith(("Get", "List", "Describe")) or (svc, op) == ("iam", "GenerateCredentialReport"), f"{svc}.{op} is not a read operation"


def test_secret_values_can_never_be_requested():
    from cloudscan.collectors.aws import ALLOWED_OPERATIONS

    forbidden = {"GetSecretValue", "GetParameter", "GetParameters", "GetParametersByPath", "BatchGetSecretValue", "Decrypt", "GetObject"}
    assert not any(op in forbidden for ops in ALLOWED_OPERATIONS.values() for op in ops)


def test_runtime_wrapper_blocks_writes_and_unlisted_reads():
    import boto3
    import pytest

    from cloudscan.collectors.aws import ReadOnlyClient
    from cloudscan.exceptions import WriteOperationBlocked

    raw = boto3.Session(aws_access_key_id="x", aws_secret_access_key="y", region_name="us-east-1").client("s3")
    ro = ReadOnlyClient(raw, "s3", set())
    for blocked in ("put_bucket_policy", "delete_bucket", "create_bucket", "get_object", "put_public_access_block"):
        with pytest.raises(WriteOperationBlocked):
            getattr(ro, blocked)
