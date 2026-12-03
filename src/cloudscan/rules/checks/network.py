from __future__ import annotations

from ...models import SecurityGroup, SgPermission
from ...netutils import DATABASE_PORTS, RDP_PORTS, RISKY_SERVICE_PORTS, SSH_PORTS
from . import CheckResult, RuleContext, check


def _ctx(perm: SgPermission, source: str) -> dict:
    return {"ip_permissions": perm.shorthand(source)}


def _port_check(res, ports: dict[int, str], label: str) -> CheckResult | None:
    """World-open TCP rules exposing any of ``ports`` (all-ports rules belong to NET-004)."""
    if not isinstance(res, SecurityGroup):
        return None
    offending, first = [], None
    for perm in res.ingress:
        if perm.all_ports or perm.protocol != "tcp":
            continue
        sources = perm.world_sources()
        matched = sorted(p for p in ports if perm.covers_port(p))
        if sources and matched:
            offending.append({
                "protocol": perm.protocol,
                "port_range": perm.port_label,
                "exposed": [f"{p} ({ports[p]})" for p in matched],
                "sources": sources,
            })
            first = first or (perm, sources[0])
    if not offending:
        return None
    return CheckResult(
        summary=f"{label} reachable from the entire internet",
        evidence={"group_id": res.group_id, "vpc_id": res.vpc_id, "in_use": res.in_use, "offending_rules": offending},
        context=_ctx(*first),
        risk_flags={"public_instance": f"Attached to instance(s) with a public IP: {', '.join(res.public_instance_ids)}"} if res.public_instance_ids else {},
    )


@check("sg_ssh_open")
def sg_ssh_open(res, ctx: RuleContext):
    return _port_check(res, SSH_PORTS, "SSH (22)")


@check("sg_rdp_open")
def sg_rdp_open(res, ctx: RuleContext):
    return _port_check(res, RDP_PORTS, "RDP (3389)")


@check("sg_database_open")
def sg_database_open(res, ctx: RuleContext):
    return _port_check(res, DATABASE_PORTS, "Database port(s)")


@check("sg_risky_ports_open")
def sg_risky_ports_open(res, ctx: RuleContext):
    return _port_check(res, RISKY_SERVICE_PORTS, "Legacy/administrative service port(s)")


@check("sg_all_traffic_open")
def sg_all_traffic_open(res, ctx: RuleContext):
    if not isinstance(res, SecurityGroup):
        return None
    offending, first = [], None
    for perm in res.ingress:
        sources = perm.world_sources()
        if perm.all_ports and sources:
            offending.append({"protocol": perm.protocol, "port_range": perm.port_label, "sources": sources})
            first = first or (perm, sources[0])
    if not offending:
        return None
    return CheckResult(
        summary="All ports/protocols are open to the entire internet",
        evidence={"group_id": res.group_id, "vpc_id": res.vpc_id, "in_use": res.in_use, "offending_rules": offending},
        context=_ctx(*first),
    )


@check("sg_default_open")
def sg_default_open(res, ctx: RuleContext):
    if not isinstance(res, SecurityGroup) or not res.is_default:
        return None
    open_rules, first = [], None
    for perm in res.ingress:
        cidrs = [*perm.ipv4_cidrs, *perm.ipv6_cidrs]
        if cidrs:
            open_rules.append({"protocol": perm.protocol, "port_range": perm.port_label, "sources": cidrs})
            first = first or (perm, cidrs[0])
    if not open_rules:
        return None
    return CheckResult(
        summary="Default security group allows inbound traffic from IP ranges",
        evidence={"group_id": res.group_id, "vpc_id": res.vpc_id, "open_rules": open_rules},
        context=_ctx(*first),
    )
