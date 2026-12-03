"""CloudScan dashboard (Streamlit). Uses the same core as the CLI and API: run_scan, Database, compare_scans, render."""

from __future__ import annotations

import io
from html import escape

import altair as alt
import pandas as pd
import streamlit as st

from cloudscan import __version__
from cloudscan.collectors.mock import MockCollector, builtin_dataset_names
from cloudscan.compare import compare_scans, render_executive_html
from cloudscan.config import ScannerConfig
from cloudscan.dashboard.theme import CSS, SEV_COLOR, STATUS_COLOR, badge, chip, gauge, icon, kpi, sev_badge
from cloudscan.exceptions import CloudScanError
from cloudscan.models import SEVERITY_ORDER, Finding, FindingStatus, ScanResult
from cloudscan.reporting import render
from cloudscan.rules import load_rules
from cloudscan.scanner import run_scan
from cloudscan.storage import Database

st.set_page_config(page_title="CloudScan", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")
st.markdown(CSS, unsafe_allow_html=True)

PAGES = ["Overview", "Findings", "Resources", "Scan History", "Compare Scans", "Reports", "Rule Coverage", "Settings"]
PAGE_ICONS = {"Overview": ":material/space_dashboard:", "Findings": ":material/bug_report:", "Resources": ":material/dns:",
              "Scan History": ":material/history:", "Compare Scans": ":material/compare_arrows:", "Reports": ":material/description:",
              "Rule Coverage": ":material/rule:", "Settings": ":material/settings:"}
SEV_LABELS = [s.label for s in SEVERITY_ORDER]
SEV_BY_LABEL = {s.label: s.value for s in SEVERITY_ORDER}
SEV_RANGE = [SEV_COLOR[s.value] for s in SEVERITY_ORDER]
STATUSES = ["New", "Still open", "Reopened"]


# ------------------------------------------------------------------ data helpers
@st.cache_resource
def get_db() -> Database:
    return Database(ScannerConfig.from_env().db_path)


def scan_label(s) -> str:
    kind = "sample" if s.source == "mock" else "live"
    return f"#{s.scan_id}  {s.finished_at:%Y-%m-%d %H:%M}  {kind}  {s.finding_count} findings"


def _run(db: Database, make_collector) -> None:
    try:
        with st.spinner("Scanning… reading configuration and evaluating rules"):
            result = run_scan(make_collector(), db)
        st.session_state["scan_id"] = result.scan.scan_id
        st.session_state["flash"] = f"Scan #{result.scan.scan_id} finished: {result.scan.finding_count} findings, {result.scan.resolved_count} resolved."
    except CloudScanError as exc:
        st.sidebar.error(f"Scan failed: {exc}")
    except Exception as exc:
        st.sidebar.error(f"Unexpected error: {type(exc).__name__}: {exc}")


def findings_frame(findings: list[Finding]) -> pd.DataFrame:
    return pd.DataFrame([{
        "ID": f.finding_id, "Severity": f.severity.label, "Title": f.title, "Service": f.service, "Resource": f.resource_name,
        "Status": f.status.label, "Risk": f.risk_score, "Region": f.region or "global",
        "First seen": f"{f.first_seen_at:%Y-%m-%d %H:%M}", "Last seen": f"{f.last_seen_at:%Y-%m-%d %H:%M}", "Rule": f.rule_id,
    } for f in findings])


def _sev_style(v: str) -> str:
    c = SEV_COLOR.get(SEV_BY_LABEL.get(v, ""), "")
    return f"color:{c};font-weight:700" if c else ""


def styled(df: pd.DataFrame):
    return df.style.map(_sev_style, subset=[c for c in ("Severity", "Highest severity") if c in df.columns])


def _theme_chart(chart: alt.Chart, height: int = 240) -> alt.Chart:
    return (chart.properties(height=height, background="transparent")
            .configure_axis(labelColor="#8fa0bd", titleColor="#8fa0bd", gridColor="#1e2b47", domainColor="#1e2b47")
            .configure_legend(labelColor="#8fa0bd", titleColor="#8fa0bd", orient="bottom", columns=3, symbolType="circle")
            .configure_view(strokeWidth=0))


def donut(df: pd.DataFrame, cat: str, color_domain: list[str], color_range: list[str], height: int = 250) -> alt.Chart:
    df = df[df["Count"] > 0]
    keep = [(d, c) for d, c in zip(color_domain, color_range, strict=True) if d in set(df[cat])]
    color_domain, color_range = [d for d, _ in keep], [c for _, c in keep]
    base = alt.Chart(df).encode(theta="Count:Q", color=alt.Color(f"{cat}:N", scale=alt.Scale(domain=color_domain, range=color_range), legend=alt.Legend(title=None)),
                                tooltip=[cat, "Count"])
    return _theme_chart(base.mark_arc(innerRadius=48, outerRadius=78, stroke="#0d1527", strokeWidth=2), height)


def header(title: str, sub: str) -> None:
    st.markdown(f'<div class="pagehead"><h1>{escape(title)}</h1><p>{escape(sub)}</p></div>', unsafe_allow_html=True)


def empty(msg: str, hint: str = "") -> None:
    st.markdown(f'<div class="empty"><b>{escape(msg)}</b><br><span>{escape(hint)}</span></div>', unsafe_allow_html=True)


def card(title: str):
    """A bordered container styled as a card (see theme.CSS, class st-key-card_*) with a small caps heading."""
    box = st.container(border=True, key="card_" + "".join(ch for ch in title.lower() if ch.isalnum()))
    box.markdown(f'<div class="cardtitle">{escape(title)}</div>', unsafe_allow_html=True)
    return box


# ------------------------------------------------------------------ sidebar + top bar
def sidebar(db: Database) -> str:
    st.sidebar.markdown(f'<div class="brand"><div class="logo">{icon("shield", 22)}</div><div><b>CloudScan</b><small>AWS security posture</small></div></div>',
                        unsafe_allow_html=True)
    page = st.sidebar.radio("Navigation", PAGES, key="page", format_func=lambda p: f"{PAGE_ICONS[p]} {p}", label_visibility="collapsed")
    st.sidebar.divider()
    with st.sidebar.expander("Run a scan", expanded=not db.list_scans(1)):
        source = st.radio("Data source", ["Sample data", "Live AWS account"], help="Sample data needs no credentials.")
        if source == "Sample data":
            names = builtin_dataset_names()
            dataset = st.selectbox("Sample dataset", names, index=names.index("insecure") if "insecure" in names else 0)
            st.caption("Scan insecure, then partially_remediated, to see resolved and new findings.")
            if st.button("Run scan", type="primary", width="stretch"):
                _run(db, lambda: MockCollector(dataset=dataset))
        else:
            profile = st.text_input("AWS profile", help="Leave empty to use the default credential chain.")
            regions = st.text_input("Regions", placeholder="us-east-1, eu-west-1 (empty = all enabled)")
            expect = st.text_input("Expected account ID", placeholder="12 digits (recommended)", help="Aborts before reading anything if the credentials belong to another account.")
            role = st.text_input("Role ARN to assume (optional)")
            ext = st.text_input("External ID (optional)", type="password")
            ok = st.checkbox("I am authorised to scan this account")
            st.caption("Read-only: CloudScan only makes Get, List and Describe calls.")
            if st.button("Run read-only scan", type="primary", disabled=not ok, width="stretch"):
                from cloudscan.collectors.aws import AWSCollector

                _run(db, lambda: AWSCollector(
                    profile=profile or None, regions=[r for r in regions.replace(",", " ").split() if r] or None,
                    role_arn=role or None, external_id=ext or None, expected_account_id=expect or None))
    st.sidebar.caption(f"CloudScan {__version__} · read-only scanner")
    return page


def topbar(db: Database, scans: list) -> ScanResult | None:
    ids = {scan_label(s): s.scan_id for s in scans}
    labels = list(ids)
    cur = st.session_state.get("scan_id", scans[0].scan_id)
    idx = list(ids.values()).index(cur) if cur in ids.values() else 0
    left, mid, right = st.columns([5, 3, 1], vertical_alignment="center")
    with mid:
        pick = st.selectbox("Scan to view", labels, index=idx, label_visibility="collapsed", help="Choose which stored scan every page shows")
    with right:
        if st.button("Refresh", icon=":material/refresh:", help="Reload scans from the database", width="stretch"):
            st.rerun()
    st.session_state["scan_id"] = ids[pick]
    with st.spinner("Loading scan…"):
        result = db.get_scan(ids[pick])
    if result is None:
        st.error("This scan could not be loaded from the database.")
        return None
    s = result.scan
    status = badge("Partial scan", "#eab308") if s.partial else badge("Complete", "#22c55e")
    kind = badge("Sample data", "#a78bfa") if s.is_mock else badge("Live AWS", "#22d3ee")
    with left:
        st.markdown(f'<div class="topbar">{chip("user", "Account", s.account_id or "unknown")}{chip("layers", "Regions", ", ".join(s.regions) or "global")}'
                    f'{chip("clock", "Last scan", f"{s.finished_at:%Y-%m-%d %H:%M} UTC")}{chip("activity", "Scan", f"#{s.scan_id}")}{status}{kind}</div>',
                    unsafe_allow_html=True)
    if s.is_mock:
        st.markdown('<div class="callout warn">Sample data — these results are not from a real AWS account.</div>', unsafe_allow_html=True)
    if s.partial:
        n = len([i for i in s.collection_issues if i.kind != "info"])
        st.markdown(f'<div class="callout warn"><b>Partial scan:</b> {n} read(s) failed or were skipped; {s.unverified_count} existing finding(s) could not be '
                    f're-verified and were <b>not</b> marked resolved. See Settings → Scan health.</div>', unsafe_allow_html=True)
    return result


# ------------------------------------------------------------------ pages
def page_overview(db: Database, r: ScanResult) -> None:
    s = r.scan
    header("Security overview", "Posture, exposure and change since the previous scan of this account.")
    sc = s.severity_counts
    row1 = [("alert", "Total findings", s.finding_count, "#22d3ee", "Findings in this scan (excluding suppressed)"),
            ("octagon", "Critical", sc.get("CRITICAL", 0), SEV_COLOR["CRITICAL"], ""), ("alert", "High", sc.get("HIGH", 0), SEV_COLOR["HIGH"], ""),
            ("activity", "Medium", sc.get("MEDIUM", 0), SEV_COLOR["MEDIUM"], ""), ("activity", "Low", sc.get("LOW", 0), SEV_COLOR["LOW"], "")]
    row2 = [("plus", "New", s.new_count, STATUS_COLOR["New"], "First time seen for this account"), ("unlock", "Still open", s.open_count, STATUS_COLOR["Still open"], "Seen before and still present"),
            ("repeat", "Reopened", s.reopened_count, STATUS_COLOR["Reopened"], "Had been resolved, came back"), ("check", "Resolved", s.resolved_count, STATUS_COLOR["Resolved"], "Gone, and verified by successful reads"),
            ("server", "Resources scanned", s.resource_count, "#94a3b8", "")]
    for row in (row1, row2):
        for col, args in zip(st.columns(5), row, strict=True):
            col.markdown(kpi(*args), unsafe_allow_html=True)
    st.write("")
    c1, c2, c3 = st.columns([1.05, 1, 1])
    c1.markdown(gauge(s.posture_score), unsafe_allow_html=True)
    sev_df = pd.DataFrame({"Severity": SEV_LABELS, "Count": [sc.get(x.value, 0) for x in SEVERITY_ORDER]})
    life = pd.DataFrame({"Status": ["New", "Still open", "Reopened", "Resolved", "Unable to verify"],
                         "Count": [s.new_count, s.open_count, s.reopened_count, s.resolved_count, s.unverified_count]})
    with c2:
        with card("Findings by severity"):
            if sev_df.Count.sum():
                st.altair_chart(donut(sev_df, "Severity", SEV_LABELS, SEV_RANGE), width="stretch")
            else:
                empty("No findings", "Every rule that ran passed.")
    with c3:
        with card("Findings lifecycle"):
            if life.Count.sum():
                st.altair_chart(donut(life, "Status", list(STATUS_COLOR), list(STATUS_COLOR.values())), width="stretch")
            else:
                empty("Nothing to show yet")
    d1, d2 = st.columns(2)
    with d1:
        with card("Findings by AWS service"):
            if r.findings:
                df = pd.DataFrame([{"Service": f.service, "Severity": f.severity.label} for f in r.findings]).value_counts().reset_index(name="Count")
                order = df.groupby("Service")["Count"].sum().sort_values(ascending=False).index.tolist()
                ch = alt.Chart(df).mark_bar(cornerRadiusEnd=3).encode(
                    y=alt.Y("Service:N", sort=order, title=None, axis=alt.Axis(labelOverlap=False)), x=alt.X("Count:Q", title=None),
                    color=alt.Color("Severity:N", scale=alt.Scale(domain=SEV_LABELS, range=SEV_RANGE), legend=alt.Legend(title=None)), tooltip=["Service", "Severity", "Count"])
                st.altair_chart(_theme_chart(ch, max(200, 30 * len(order))), width="stretch")
            else:
                empty("No findings")
    with d2:
        with card("Posture score trend"):
            hist = list(reversed(db.list_scans(100, s.scope_key)))
            if len(hist) >= 2:
                df = pd.DataFrame({"Scan": [f"#{x.scan_id}" for x in hist], "Score": [x.posture_score for x in hist], "Findings": [x.finding_count for x in hist]})
                base = alt.Chart(df).encode(x=alt.X("Scan:N", sort=None, title=None), tooltip=["Scan", "Score", "Findings"])
                ch = base.mark_area(line={"color": "#22d3ee"}, color=alt.Gradient(gradient="linear", stops=[alt.GradientStop(color="#22d3ee55", offset=1), alt.GradientStop(color="#22d3ee00", offset=0)],
                                                                                    x1=1, x2=1, y1=1, y2=0)).encode(y=alt.Y("Score:Q", scale=alt.Scale(domain=[0, 100]), title=None)) + base.mark_point(color="#22d3ee", size=60, filled=True).encode(y="Score:Q")
                st.altair_chart(_theme_chart(ch, 240), width="stretch")
            else:
                empty("Run two or more scans to see the trend", "Scan insecure, then partially_remediated.")
    e1, e2 = st.columns(2)
    with e1:
        with card("Resource security overview"):
            if r.resources:
                worst: dict[str, str] = {}
                for f in sorted(r.findings, key=lambda x: x.severity.rank):
                    worst.setdefault(f.resource_id, f.severity.label)
                df = pd.DataFrame([{"Type": x.resource_type, "Highest severity": worst.get(x.resource_id, "No findings")} for x in r.resources]).value_counts().reset_index(name="Count")
                dom = [*SEV_LABELS, "No findings"]
                ch = alt.Chart(df).mark_bar(cornerRadiusEnd=3).encode(
                    y=alt.Y("Type:N", sort="-x", title=None, axis=alt.Axis(labelOverlap=False)), x=alt.X("Count:Q", title=None),
                    color=alt.Color("Highest severity:N", scale=alt.Scale(domain=dom, range=[dict(zip([*SEV_LABELS, "No findings"], [*SEV_RANGE, "#1f9d6b"], strict=True))[d] for d in dom]), legend=alt.Legend(title=None)), tooltip=["Type", "Highest severity", "Count"])
                st.altair_chart(_theme_chart(ch, max(200, 28 * df["Type"].nunique())), width="stretch")
            else:
                empty("No resources collected")
    with e2:
        with card("Top risks"):
            if r.findings:
                top = sorted(r.findings, key=lambda f: (-f.risk_score, f.title))[:8]
                df = findings_frame(top)[["Severity", "Title", "Resource"]]
                st.dataframe(styled(df), hide_index=True, width="stretch")
                st.caption("Open the Findings page to investigate evidence and remediation.")
            else:
                empty("No findings to prioritise")


def page_findings(r: ScanResult) -> None:
    header("Findings", "Investigate misconfigurations with evidence, impact and remediation. CloudScan never changes your account.")
    if not r.findings:
        empty("No findings", "Every rule that ran passed." if not r.scan.partial else "The scan was partial, so absence of findings is not proof of safety.")
        return
    f1, f2, f3, f4 = st.columns([2, 2, 2, 3])
    sev = f1.multiselect("Severity", SEV_LABELS, default=SEV_LABELS)
    status = f2.multiselect("Lifecycle status", STATUSES, default=STATUSES)
    services = sorted({f.service for f in r.findings})
    svc = f3.multiselect("AWS service", services, default=services)
    q = f4.text_input("Search", placeholder="resource, rule ID, title or text").strip().lower()
    g1, g2, g3, g4 = st.columns([3, 1, 1, 1], vertical_alignment="bottom")
    sort_by = g1.selectbox("Sort by", ["Severity", "Risk", "Last seen", "First seen", "Service", "Title"])
    desc = g2.toggle("Descending", value=True)
    size = g3.selectbox("Rows per page", [10, 25, 50, 100], index=1)
    shown = [f for f in r.findings if f.severity.label in sev and f.status.label in status and f.service in svc
             and (not q or q in f"{f.resource_name} {f.rule_id} {f.title} {f.summary} {f.finding_id}".lower())]
    keys = {"Severity": lambda f: (f.severity.rank, f.risk_score), "Risk": lambda f: f.risk_score, "Last seen": lambda f: f.last_seen_at,
            "First seen": lambda f: f.first_seen_at, "Service": lambda f: f.service, "Title": lambda f: f.title}
    shown.sort(key=keys[sort_by], reverse=desc)
    if not shown:
        empty("No findings match these filters", "Clear a filter or the search box.")
        return
    pages = max(1, -(-len(shown) // size))
    p = g4.number_input(f"Page (1-{pages})", 1, pages, 1) if pages > 1 else 1
    chunk = shown[(p - 1) * size: p * size]
    st.caption(f"Showing {(p - 1) * size + 1}-{(p - 1) * size + len(chunk)} of {len(shown)} findings · select a row to investigate")
    ev = st.dataframe(styled(findings_frame(chunk)), hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row", key=f"ft_{p}_{size}_{sort_by}_{desc}_{len(shown)}")
    chosen = ev.selection.rows[0] if ev.selection.rows else None
    labels = [f"{f.finding_id} · {f.severity.label} · {f.rule_id} · {f.resource_name}" for f in chunk]
    pick = st.selectbox("Investigate finding", labels, index=chosen if chosen is not None and chosen < len(chunk) else 0, help="Or select a row in the table above")
    finding_detail(chunk[labels.index(pick)])


def finding_detail(f: Finding) -> None:
    c = SEV_COLOR[f.severity.value]
    st.markdown(f'<div class="card" style="border-left:4px solid {c}"><div style="display:flex;gap:.6rem;align-items:center;flex-wrap:wrap">{sev_badge(f.severity.value, f.severity.label)}'
                f'{badge(f.status.label, STATUS_COLOR.get(f.status.label, "#94a3b8"))}<span style="color:var(--muted);font-size:.8rem">{escape(f.finding_id)} · {escape(f.rule_id)} · risk {f.risk_score}</span></div>'
                f'<h3 style="margin:.6rem 0 .2rem">{escape(f.title)}</h3><div style="color:var(--muted)">{escape(f.summary)}</div></div>', unsafe_allow_html=True)
    if f.risk_adjustments:
        st.caption(f"Severity moved from {f.base_severity.label} to {f.severity.label}: " + "; ".join(a.reason for a in f.risk_adjustments))
    t1, t2, t3, t4 = st.tabs(["Overview", "Evidence", "Remediation", "References"])
    with t1:
        st.markdown("**Why it matters**")
        st.write(f.impact)
        st.markdown(f'<div class="card"><div class="kv"><div>Resource</div><div>{escape(f.resource_name)}</div><div>Resource ID</div><div style="word-break:break-all">{escape(f.resource_id)}</div>'
                    f'<div>Type / service</div><div>{escape(f.resource_type)} · {escape(f.service)}</div><div>Region / account</div><div>{escape(f.region or "global")} · {escape(f.account_id or "-")}</div>'
                    f'<div>Lifecycle status</div><div>{escape(f.status.label)}{f" (reopened {f.reopened_count} times)" if f.reopened_count else ""}</div>'
                    f'<div>First seen</div><div>{f.first_seen_at:%Y-%m-%d %H:%M} UTC (scan #{f.first_seen_scan_id})</div><div>Last seen</div><div>{f.last_seen_at:%Y-%m-%d %H:%M} UTC</div>'
                    f'<div>Confidence</div><div>{escape(str(f.confidence))}{" · cross-account" if f.cross_account else ""}</div></div></div>', unsafe_allow_html=True)
    with t2:
        st.markdown("**Evidence**")
        st.json(f.evidence, expanded=True)
    with t3:
        st.markdown("**How to fix it**")
        st.write(f.remediation.summary)
        st.markdown("\n".join(f"{i}. {x}" for i, x in enumerate(f.remediation.steps, 1)))
        if f.remediation.cli_example:
            st.caption("Example command. CloudScan does not run it; review it before you do.")
            st.code(f.remediation.cli_example, language="bash")
        st.markdown(f"**Check the fix:** {f.remediation.verification}")
    with t4:
        links = [f"- [{x.title}]({x.url})" for x in f.references] + [f"- {b}" for b in f.benchmarks]
        st.markdown("\n".join(links) if links else "No references.")


def page_resources(r: ScanResult) -> None:
    header("Resource inventory", "Everything collected in this scan and the findings attached to each resource.")
    if not r.resources:
        empty("No resources collected", "Check Settings → Scan health for failed or skipped reads.")
        return
    by_res: dict[str, list[Finding]] = {}
    for f in r.findings:
        by_res.setdefault(f.resource_id, []).append(f)
    rows = []
    for x in r.resources:
        fs = by_res.get(x.resource_id, [])
        rows.append({"Name": x.name, "Type": x.resource_type, "Service": fs[0].service if fs else "—", "Region": x.region or "global", "Findings": len(fs),
                     "Highest severity": min(fs, key=lambda f: -f.severity.rank).severity.label if fs else "None", "ID": x.resource_id})
    df = pd.DataFrame(rows)
    a, b, c, d = st.columns([2, 2, 2, 3])
    types = a.multiselect("Resource type", sorted(df.Type.unique()))
    regions = b.multiselect("Region", sorted(df.Region.unique()))
    only = c.toggle("Only with findings")
    q = d.text_input("Search resources", placeholder="name, ID or type").strip().lower()
    if types:
        df = df[df.Type.isin(types)]
    if regions:
        df = df[df.Region.isin(regions)]
    if only:
        df = df[df.Findings > 0]
    if q:
        df = df[df.apply(lambda s: q in f"{s.Name} {s.ID} {s.Type}".lower(), axis=1)]
    if df.empty:
        empty("No resources match these filters")
        return
    df = df.sort_values("Findings", ascending=False)
    st.caption(f"{len(df)} of {len(r.resources)} resources")
    st.dataframe(styled(df), hide_index=True, width="stretch")
    pick = st.selectbox("Resource details", [f"{n} · {t}" for n, t in zip(df.Name, df.Type, strict=True)])
    row = df.iloc[[f"{n} · {t}" for n, t in zip(df.Name, df.Type, strict=True)].index(pick)]
    res = next(x for x in r.resources if x.resource_id == row.ID)
    left, right = st.columns(2)
    with left:
        st.markdown("**Configuration collected**")
        st.json(res.model_dump(mode="json"), expanded=False)
    with right:
        st.markdown(f"**Findings on this resource ({len(by_res.get(res.resource_id, []))})**")
        fs = by_res.get(res.resource_id, [])
        if fs:
            st.dataframe(styled(findings_frame(fs)[["Severity", "Rule", "Title", "Status"]]), hide_index=True, width="stretch")
        else:
            empty("No findings on this resource")


def page_history(db: Database, r: ScanResult) -> None:
    header("Scan history", "Every stored scan of this account and how the posture changed.")
    scans = db.list_scans(100, r.scan.scope_key)
    df = pd.DataFrame([{"Scan": f"#{x.scan_id}", "Finished (UTC)": f"{x.finished_at:%Y-%m-%d %H:%M}", "Source": "Sample" if x.source == "mock" else "Live",
                        "Status": "Partial" if x.partial else "Complete", "Findings": x.finding_count, "Critical": x.severity_counts.get("CRITICAL", 0),
                        "High": x.severity_counts.get("HIGH", 0), "New": x.new_count, "Open": x.open_count, "Resolved": x.resolved_count, "Score": x.posture_score} for x in scans])
    if len(scans) >= 2:
        a, b = st.columns(2)
        h = list(reversed(scans))
        sdf = pd.DataFrame([{"Scan": f"#{x.scan_id}", "Severity": sv.label, "Count": x.severity_counts.get(sv.value, 0)} for x in h for sv in SEVERITY_ORDER])
        with a:
            with card("Findings per scan by severity"):
                ch = alt.Chart(sdf).mark_bar().encode(x=alt.X("Scan:N", sort=None, title=None), y=alt.Y("Count:Q", title=None),
                                                      color=alt.Color("Severity:N", scale=alt.Scale(domain=SEV_LABELS, range=SEV_RANGE), legend=alt.Legend(title=None)), tooltip=["Scan", "Severity", "Count"])
                st.altair_chart(_theme_chart(ch), width="stretch")
        with b:
            with card("Posture score"):
                pdf = pd.DataFrame({"Scan": [f"#{x.scan_id}" for x in h], "Score": [x.posture_score for x in h]})
                ch = alt.Chart(pdf).mark_line(point=alt.OverlayMarkDef(filled=True, size=70), color="#22d3ee").encode(x=alt.X("Scan:N", sort=None, title=None),
                                                                                                                         y=alt.Y("Score:Q", scale=alt.Scale(domain=[0, 100]), title=None), tooltip=["Scan", "Score"])
                st.altair_chart(_theme_chart(ch), width="stretch")
    else:
        empty("Only one scan so far", "Run another scan to see the trend.")
    st.dataframe(df, hide_index=True, width="stretch")
    pick = st.selectbox("Open a scan", [scan_label(x) for x in scans])
    if st.button("View this scan", type="primary"):
        st.session_state["scan_id"] = scans[[scan_label(x) for x in scans].index(pick)].scan_id
        st.rerun()


def page_compare(db: Database, r: ScanResult) -> None:
    header("Compare scans", "What changed between two scans of the same account. Absence is only “resolved” when every needed read succeeded.")
    scans = sorted(db.list_scans(100, r.scan.scope_key), key=lambda x: x.scan_id)
    if len(scans) < 2:
        empty("Need at least two scans of this account", "Run scan 'insecure' then 'partially_remediated' from the sidebar.")
        return
    labels = [scan_label(x) for x in scans]
    c1, c2 = st.columns(2)
    cur = [x.scan_id for x in scans].index(r.scan.scan_id)
    base_l = c1.selectbox("Baseline (older)", labels, index=max(0, cur - 1))
    targ_l = c2.selectbox("Target (newer)", labels, index=cur if cur > 0 else len(labels) - 1)
    bs, ts = scans[labels.index(base_l)], scans[labels.index(targ_l)]
    if bs.scan_id >= ts.scan_id:
        st.warning("Choose an older baseline and a newer target.")
        return
    base, targ = db.get_scan(bs.scan_id), db.get_scan(ts.scan_id)
    if base is None or targ is None:
        st.error("One of the scans could not be loaded.")
        return
    cmp = compare_scans(base, targ)
    reopened = [f for f in targ.findings if f.status == FindingStatus.REOPENED]
    cols = st.columns(6)
    items = [("activity", "Score change", f"{cmp['score_delta']:+d}", "#22c55e" if cmp["score_delta"] >= 0 else "#ef4444"), ("plus", "New", len(cmp["new"]), STATUS_COLOR["New"]),
             ("check", "Resolved", len(cmp["resolved"]), STATUS_COLOR["Resolved"]), ("unlock", "Still open", cmp["persisting"], STATUS_COLOR["Still open"]),
             ("repeat", "Reopened", len(reopened), STATUS_COLOR["Reopened"]), ("alert", "Unable to verify", len(cmp["unable_to_verify"]), STATUS_COLOR["Unable to verify"])]
    for col, it in zip(cols, items, strict=True):
        col.markdown(kpi(*it), unsafe_allow_html=True)
    st.write("")
    a, b = st.columns([1, 2])
    a.markdown(f'<div class="card"><h4>Posture</h4><div class="kv"><div>Baseline</div><div><b>{cmp["base_score"]}</b>/100</div><div>Target</div><div><b>{cmp["target_score"]}</b>/100</div></div></div>', unsafe_allow_html=True)
    with b:
        df = pd.DataFrame({"Change": ["New", "Resolved", "Still open", "Reopened", "Unable to verify"],
                           "Count": [len(cmp["new"]), len(cmp["resolved"]), cmp["persisting"], len(reopened), len(cmp["unable_to_verify"])]})
        ch = alt.Chart(df).mark_bar(cornerRadiusEnd=4).encode(y=alt.Y("Change:N", sort=None, title=None), x=alt.X("Count:Q", title=None),
                                                              color=alt.Color("Change:N", scale=alt.Scale(domain=["New", "Resolved", "Still open", "Reopened", "Unable to verify"], range=[STATUS_COLOR[k] for k in ["New", "Resolved", "Still open", "Reopened", "Unable to verify"]]), legend=None),
                                                              tooltip=["Change", "Count"])
        st.altair_chart(_theme_chart(ch, 170), width="stretch")
    for title, key in (("New findings", "new"), ("Resolved findings", "resolved"), ("Unable to verify (not resolved)", "unable_to_verify")):
        with st.expander(f"{title} ({len(cmp[key])})", expanded=key in ("new", "resolved") and bool(cmp[key])):
            if cmp[key]:
                st.dataframe(pd.DataFrame(cmp[key]), hide_index=True, width="stretch")
            else:
                st.caption("None.")
    if cmp["severity_changed"]:
        with st.expander(f"Severity changed ({len(cmp['severity_changed'])})"):
            st.dataframe(pd.DataFrame(cmp["severity_changed"]), hide_index=True, width="stretch")


def page_reports(r: ScanResult) -> None:
    header("Reports", "Export this scan. Formats provided by CloudScan: JSON, CSV and HTML (no PDF export).")
    stem = f"cloudscan-scan-{r.scan.scan_id}"
    try:
        data = {"json": render(r, "json"), "csv": render(r, "csv"), "html": render(r, "html")}
    except Exception as exc:
        st.error(f"Could not render reports: {exc}")
        return
    meta = [("json", "JSON", "Full machine-readable scan: findings, evidence, resources, lifecycle.", "application/json"),
            ("csv", "CSV", "One row per finding for spreadsheets and ticket imports.", "text/csv"),
            ("html", "HTML", "Self-contained report to share with managers and auditors.", "text/html")]
    for col, (k, name, desc, mime) in zip(st.columns(3), meta, strict=True):
        with col:
            st.markdown(f'<div class="card"><h4>{name} report</h4><div style="color:var(--muted);font-size:.88rem;min-height:2.6rem">{desc}</div></div>', unsafe_allow_html=True)
            st.download_button(f"Download {name}", data[k], f"{stem}.{k}", mime, width="stretch", type="primary" if k == "html" else "secondary", key=f"dl_{k}")
    st.download_button("Download executive summary (HTML)", render_executive_html(r), f"{stem}-executive.html", "text/html")
    st.markdown("#### Preview")
    p1, p2, p3 = st.tabs(["HTML", "CSV", "JSON"])
    with p1:
        # Deliberately no in-page rendering of the HTML report: it is a standalone document, and embedding it would give
        # report content scripting access to the dashboard. Download it and open it in a browser instead.
        st.markdown('<div class="callout">The HTML report is a self-contained page with severity summary, evidence, impact and remediation for every finding. '
                    'Download it above and open it in your browser (it contains no external resources). A sample is in <code>examples/reports/</code>.</div>', unsafe_allow_html=True)
    with p2:
        st.dataframe(pd.read_csv(io.StringIO(data["csv"])).head(25), hide_index=True, width="stretch")
    with p3:
        st.code(data["json"][:4000] + ("\n…" if len(data["json"]) > 4000 else ""), language="json")


def page_rules(r: ScanResult) -> None:
    header("Rule coverage", "Detection rules shipped with CloudScan (from the rule definition files).")
    rules = load_rules()
    on = [x for x in rules if x.enabled]
    a, b, c, d = st.columns(4)
    a.markdown(kpi("layers", "Total rules", len(rules), "#22d3ee"), unsafe_allow_html=True)
    b.markdown(kpi("check", "Enabled by default", len(on), "#22c55e"), unsafe_allow_html=True)
    c.markdown(kpi("unlock", "Disabled by default", len(rules) - len(on), "#94a3b8", "Opt-in rules; enable via rule config"), unsafe_allow_html=True)
    d.markdown(kpi("activity", "Evaluated in this scan", r.scan.rules_evaluated, "#a78bfa"), unsafe_allow_html=True)
    st.write("")
    df = pd.DataFrame([{"ID": x.id, "Severity": x.severity.label, "Service": x.service, "Category": x.category, "Title": x.title, "Enabled": x.enabled,
                        "Benchmarks": "; ".join(x.benchmarks), "Description": x.description} for x in rules])
    g1, g2 = st.columns(2)
    with g1:
        with card("Rules by AWS service"):
            cdf = df.groupby(["Service", "Severity"]).size().reset_index(name="Rules")
            order = df.groupby("Service").size().sort_values(ascending=False).index.tolist()
            ch = alt.Chart(cdf).mark_bar(cornerRadiusEnd=3).encode(y=alt.Y("Service:N", sort=order, title=None, axis=alt.Axis(labelOverlap=False)), x=alt.X("Rules:Q", title=None),
                                                                   color=alt.Color("Severity:N", scale=alt.Scale(domain=SEV_LABELS, range=SEV_RANGE), legend=alt.Legend(title=None)), tooltip=["Service", "Severity", "Rules"])
            st.altair_chart(_theme_chart(ch, max(220, 24 * len(order))), width="stretch")
    with g2:
        with card("Rule severity distribution"):
            sdf = df.groupby("Severity").size().reindex(SEV_LABELS, fill_value=0).reset_index(name="Count")
            sdf = sdf[sdf.Count > 0]
            st.altair_chart(donut(sdf, "Severity", SEV_LABELS, SEV_RANGE, 260), width="stretch")
    f1, f2, f3 = st.columns([2, 2, 3])
    sv = f1.multiselect("Severity", SEV_LABELS, key="rsev")
    svc = f2.multiselect("Service", sorted(df.Service.unique()), key="rsvc")
    q = f3.text_input("Search rules", placeholder="ID, title or description", key="rq").strip().lower()
    if sv:
        df = df[df.Severity.isin(sv)]
    if svc:
        df = df[df.Service.isin(svc)]
    if q:
        df = df[df.apply(lambda s: q in f"{s.ID} {s.Title} {s.Description}".lower(), axis=1)]
    st.caption(f"{len(df)} rules")
    if df.empty:
        empty("No rules match these filters")
        return
    st.dataframe(styled(df.drop(columns=["Description"])), hide_index=True, width="stretch")
    pick = st.selectbox("Rule description", [f"{i} · {t}" for i, t in zip(df.ID, df.Title, strict=True)])
    row = df.iloc[[f"{i} · {t}" for i, t in zip(df.ID, df.Title, strict=True)].index(pick)]
    st.markdown(f'<div class="card">{sev_badge(SEV_BY_LABEL[row.Severity], row.Severity)} <b style="margin-left:.5rem">{escape(row.ID)}</b><p style="margin:.6rem 0 0">{escape(row.Description)}</p>'
                f'<p style="color:var(--muted);font-size:.85rem;margin:.4rem 0 0">{escape(row.Benchmarks or "No benchmark mapping")}</p></div>', unsafe_allow_html=True)


def page_settings(r: ScanResult) -> None:
    header("Settings", "Read-only view of the active configuration and the health of the selected scan. Change settings with environment variables.")
    try:
        cfg = ScannerConfig.from_env()
    except CloudScanError as exc:
        st.error(f"Configuration problem: {exc}")
        return
    rows = [("Database", str(cfg.db_path), "CLOUDSCAN_DB_PATH"), ("Report directory", str(cfg.report_dir), "CLOUDSCAN_REPORT_DIR"), ("Log level", cfg.log_level, "CLOUDSCAN_LOG_LEVEL"),
            ("AWS profile", cfg.aws_profile or "default credential chain", "CLOUDSCAN_AWS_PROFILE"), ("AWS regions", ", ".join(cfg.aws_regions) or "all enabled", "CLOUDSCAN_AWS_REGIONS"),
            ("Role ARN", cfg.aws_role_arn or "—", "CLOUDSCAN_AWS_ROLE_ARN"), ("Expected account", cfg.expected_account_id or "—", "CLOUDSCAN_EXPECT_ACCOUNT_ID"),
            ("Rule config file", str(cfg.rule_config_path) if cfg.rule_config_path else "—", "CLOUDSCAN_RULE_CONFIG"), ("API key", "configured" if cfg.api_key else "not set", "CLOUDSCAN_API_KEY")]
    st.markdown("#### Configuration")
    st.dataframe(pd.DataFrame(rows, columns=["Setting", "Value", "Environment variable"]), hide_index=True, width="stretch")
    st.caption("Secret values (API key, External ID) are never displayed. Sample datasets: " + ", ".join(builtin_dataset_names()))
    s = r.scan
    st.markdown("#### Scan health")
    issues = [i for i in s.collection_issues if i.kind != "info"]
    k1, k2, k3, k4 = st.columns(4)
    k1.markdown(kpi("check" if not issues else "alert", "Failed or skipped reads", len(issues), "#22c55e" if not issues else "#eab308"), unsafe_allow_html=True)
    k2.markdown(kpi("activity", "Rule errors", len(s.rule_errors), "#22c55e" if not s.rule_errors else "#ef4444"), unsafe_allow_html=True)
    k3.markdown(kpi("unlock", "Suppressed by exclusions", s.suppressed_count, "#a78bfa"), unsafe_allow_html=True)
    k4.markdown(kpi("clock", "Scan duration (s)", round(s.metrics.get("collection_seconds", 0) + s.metrics.get("evaluation_seconds", 0), 2), "#22d3ee"), unsafe_allow_html=True)
    if issues:
        st.dataframe(pd.DataFrame([{"Service": i.service, "Operation": i.operation, "Kind": i.kind, "Region": i.region or "", "Resource": i.resource or "", "Message": i.message} for i in issues]),
                     hide_index=True, width="stretch")
    else:
        st.markdown('<div class="callout">No failed or skipped reads. A failed read never resolves a finding.</div>', unsafe_allow_html=True)
    if r.suppressed:
        with st.expander("Suppressed findings (audit trail)"):
            st.dataframe(pd.DataFrame([{"Rule": x.rule_id, "Resource": x.resource_name, "Reason": x.reason, "Expires": x.expires or ""} for x in r.suppressed]), hide_index=True, width="stretch")
    if r.unverified:
        with st.expander(f"Unable to verify ({len(r.unverified)})"):
            st.dataframe(pd.DataFrame([{"Rule": x.rule_id, "Resource": x.resource_name, "Reason": x.reason} for x in r.unverified]), hide_index=True, width="stretch")
    if r.resolved:
        with st.expander(f"Resolved in this scan ({len(r.resolved)})"):
            st.dataframe(pd.DataFrame([{"Rule": x.rule_id, "Resource": x.resource_name, "Was": x.severity.label, "Finding": x.title, "Why resolved": x.reason} for x in r.resolved]), hide_index=True, width="stretch")
    calls = s.metrics.get("api_calls", {})
    with st.expander(f"API reads attempted ({len(calls) or len(s.api_operations)})"):
        st.dataframe(pd.DataFrame([{"Operation": k, "Calls": v} for k, v in calls.items()]) if calls else pd.DataFrame({"Operation": s.api_operations}), hide_index=True, width="stretch")


# ------------------------------------------------------------------ main
def main() -> None:
    db = get_db()
    page = sidebar(db)
    if "flash" in st.session_state:
        st.toast(st.session_state.pop("flash"), icon="✅")
    scans = db.list_scans(100)
    if not scans:
        st.markdown(f'<div class="hero"><div style="color:var(--accent)">{icon("shield", 44)}</div></div>', unsafe_allow_html=True)
        st.title("Scan your cloud for misconfigurations")
        st.write("CloudScan reads your configuration, finds risky settings, explains why they matter and tells you how to fix them. It never changes anything.")
        st.write("Try it now with sample data. No AWS account or credentials are needed.")
        if st.button("Run sample scan", type="primary"):
            _run(db, lambda: MockCollector(dataset="insecure"))
            st.rerun()
        return
    result = topbar(db, scans)
    if result is None:
        return
    try:
        if page == "Overview":
            page_overview(db, result)
        elif page == "Findings":
            page_findings(result)
        elif page == "Resources":
            page_resources(result)
        elif page == "Scan History":
            page_history(db, result)
        elif page == "Compare Scans":
            page_compare(db, result)
        elif page == "Reports":
            page_reports(result)
        elif page == "Rule Coverage":
            page_rules(result)
        else:
            page_settings(result)
    except Exception as exc:
        st.error(f"This page could not be rendered: {type(exc).__name__}: {exc}")


main()
