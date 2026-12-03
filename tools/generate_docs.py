"""Regenerate docs/RULES.md from the rule definitions:  python tools/generate_docs.py"""
import pathlib

from cloudscan.rules import load_rules

rules = load_rules()
out = ["# Rule catalogue", "", f"CloudScan ships {len(rules)} rules. This file is generated from the JSON rule definitions in "
       "`src/cloudscan/rules/definitions/` (run `python tools/generate_docs.py` to refresh it).", "",
       "| ID | Severity | Service | What it detects |", "|---|---|---|---|"]
out += [f"| {r.id} | {r.severity.label} | {r.service} | {r.title} |" for r in rules]
out += ["", "Severity can be raised or lowered by one level from context (for example, a bucket tagged "
        "`data-classification=confidential`, or a security group attached to nothing). The finding records the "
        "base severity and the reason for any change.", ""]
for r in rules:
    out += [f"## {r.id}: {r.title}", "", f"**Severity:** {r.severity.label} &nbsp; **Service:** {r.service} &nbsp; **Category:** {r.category}", "",
            f"**What it checks.** {r.description}", "", f"**Why it matters.** {r.impact}", "",
            "**Evidence collected.** " + "; ".join(r.evidence_requirements) + ".", "",
            f"**How to fix it.** {r.remediation.summary}", ""]
    out += [f"{i}. {s}" for i, s in enumerate(r.remediation.steps, 1)] + [""]
    if r.remediation.cli_example:
        out += ["Example command (CloudScan never runs it):", "", "```bash", r.remediation.cli_example, "```", ""]
    if r.benchmarks:
        out += ["**Benchmarks.** " + "; ".join(r.benchmarks), ""]
    out += ["**References.** " + "; ".join(f"[{x.title}]({x.url})" for x in r.references), ""]
pathlib.Path(__file__).resolve().parents[1].joinpath("docs", "RULES.md").write_text("\n".join(out), encoding="utf-8")
print("wrote docs/RULES.md")
