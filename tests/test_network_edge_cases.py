"""Edge-case detection matrix for the public-exposure network rules (positive and negative)."""
import pytest

from cloudscan.models import SecurityGroup, SgPermission
from cloudscan.rules import RuleEngine

ENGINE = RuleEngine()


def sg(*perms, default=False):
    return SecurityGroup(resource_id="arn:aws:ec2:us-east-1:111122223333:security-group/sg-1", name="default" if default else "g",
                         region="us-east-1", account_id="111122223333", group_id="sg-1", is_default=default,
                         ingress=list(perms))


def ids(*perms, **kw):
    findings, errors, _ = ENGINE.evaluate([sg(*perms, **kw)], "mock")
    assert not errors
    return {f.rule_id for f in findings}


def P(proto="tcp", lo=None, hi=None, v4=(), v6=(), groups=()):
    return SgPermission(protocol=proto, from_port=lo, to_port=hi, ipv4_cidrs=list(v4), ipv6_cidrs=list(v6), referenced_groups=list(groups))


W4, W6 = "0.0.0.0/0", "::/0"


@pytest.mark.parametrize("perm,rule", [
    (P("tcp", 22, 22, [W4]), "NET-001"),
    (P("tcp", 22, 22, v6=[W6]), "NET-001"),
    (P("tcp", 20, 25, [W4]), "NET-001"),
    (P("tcp", 3389, 3389, [W4]), "NET-002"),
    (P("tcp", 3000, 4000, v6=[W6]), "NET-002"),
    (P("tcp", 0, 65535, [W4]), "NET-004"),
    (P("-1", None, None, [W4]), "NET-004"),
])
def test_public_exposure_detected(perm, rule):
    assert rule in ids(perm)


@pytest.mark.parametrize("perm,rule", [
    (P("tcp", 22, 22, ["10.0.0.0/8"]), "NET-001"),
    (P("tcp", 22, 22, ["203.0.113.5/32"]), "NET-001"),
    (P("tcp", 22, 22, groups=["sg-2"]), "NET-001"),
    (P("udp", 22, 22, [W4]), "NET-001"),
    (P("tcp", 443, 443, [W4]), "NET-001"),
    (P("tcp", 23, 3388, [W4]), "NET-002"),
    (P("tcp", 3390, 3390, [W4]), "NET-002"),
    (P("icmp", -1, -1, [W4]), "NET-004"),
])
def test_non_exposure_not_flagged(perm, rule):
    assert rule not in ids(perm)


def test_empty_group_and_null_ports_do_not_crash_or_flag():
    assert ids() == set()
    assert "NET-001" not in ids(P("udp", None, None, [W4]))
