"""Visual layer for the CloudScan dashboard: palette, CSS and small HTML components (no data logic here)."""

from __future__ import annotations

from html import escape

SEV_COLOR = {"CRITICAL": "#ef4444", "HIGH": "#f97316", "MEDIUM": "#eab308", "LOW": "#3b82f6", "INFORMATIONAL": "#64748b"}
STATUS_COLOR = {"New": "#22d3ee", "Still open": "#a78bfa", "Reopened": "#f472b6", "Resolved": "#34d399", "Unable to verify": "#94a3b8"}

# Feather-style 24x24 stroke icons (inline SVG, so they render identically everywhere)
_ICONS = {
    "shield": "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z",
    "alert": "M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0zM12 9v4M12 17h.01",
    "octagon": "M7.9 2h8.2L22 7.9v8.2L16.1 22H7.9L2 16.1V7.9zM12 8v4M12 16h.01",
    "activity": "M22 12h-4l-3 9L9 3l-3 9H2",
    "check": "M22 11.1V12a10 10 0 1 1-5.9-9.1M22 4 12 14l-3-3",
    "server": "M2 3h20v8H2zM2 13h20v8H2zM6 7h.01M6 17h.01",
    "layers": "M12 2 2 7l10 5 10-5zM2 17l10 5 10-5M2 12l10 5 10-5",
    "plus": "M12 5v14M5 12h14",
    "repeat": "M17 1l4 4-4 4M3 11V9a4 4 0 0 1 4-4h14M7 23l-4-4 4-4M21 13v2a4 4 0 0 1-4 4H3",
    "unlock": "M3 11h18v11H3zM7 11V7a5 5 0 0 1 9.9-1",
    "clock": "M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zM12 6v6l4 2",
    "user": "M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2M12 3a4 4 0 1 0 0 8 4 4 0 0 0 0-8z",
}


def icon(name: str, size: int = 18) -> str:
    return (f'<svg width="{size}" height="{size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
            f'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="{_ICONS[name]}"/></svg>')


CSS = """
<style>
:root{--bg:#0a0f1c;--panel:#111a2e;--panel2:#0d1527;--line:#1e2b47;--text:#e6edf7;--muted:#8fa0bd;--accent:#22d3ee;--accent2:#6366f1;}
html,body,[data-testid="stApp"]{background:var(--bg)!important;color:var(--text);font-family:Inter,"Segoe UI",system-ui,-apple-system,sans-serif;}
[data-testid="stHeader"]{background:transparent;height:2.2rem}
[data-testid="stToolbar"],[data-testid="stDecoration"],footer,#MainMenu{display:none!important}
.block-container{max-width:1480px;padding:1.1rem 2rem 3rem}
h1,h2,h3,h4{letter-spacing:-.01em;color:var(--text)}
/* sidebar */
[data-testid="stSidebar"]{background:linear-gradient(180deg,#0c1426 0%,#090e1b 100%);border-right:1px solid var(--line)}
[data-testid="stSidebar"] .block-container,[data-testid="stSidebarUserContent"]{padding-top:1rem}
.brand{display:flex;align-items:center;gap:.7rem;padding:.2rem .2rem 1rem;border-bottom:1px solid var(--line);margin-bottom:.9rem}
.brand .logo{width:38px;height:38px;border-radius:11px;background:linear-gradient(135deg,var(--accent),var(--accent2));display:flex;align-items:center;justify-content:center;color:#04121f;box-shadow:0 6px 18px rgba(34,211,238,.25)}
.brand b{font-size:1.15rem;letter-spacing:-.01em}.brand small{display:block;color:var(--muted);font-size:.72rem;margin-top:-2px}
[data-testid="stSidebar"] [role="radiogroup"]{gap:.15rem}
[data-testid="stSidebar"] [role="radiogroup"] label{padding:.55rem .75rem;border-radius:10px;width:100%;border:1px solid transparent;transition:background .15s,border-color .15s,transform .15s;cursor:pointer}
[data-testid="stSidebar"] [role="radiogroup"] label:hover{background:rgba(99,102,241,.12);transform:translateX(2px)}
[data-testid="stSidebar"] [data-testid="stRadioOption"][data-selected="true"]{background:linear-gradient(90deg,rgba(34,211,238,.16),rgba(99,102,241,.14));border-color:rgba(34,211,238,.35)}
[data-testid="stSidebar"] [data-testid="stRadioOption"]>div>div:first-child{display:none}
[data-testid="stSidebar"] [role="radiogroup"] label p{font-weight:500;font-size:.93rem}
/* top bar */
.topbar{display:flex;flex-wrap:wrap;align-items:center;gap:.55rem;padding:.2rem 0 .9rem}
.chip{display:inline-flex;align-items:center;gap:.4rem;background:var(--panel);border:1px solid var(--line);border-radius:999px;padding:.3rem .8rem;font-size:.8rem;color:var(--muted)}
.chip b{color:var(--text);font-weight:600}.chip svg{color:var(--accent)}
.badge{display:inline-flex;align-items:center;gap:.35rem;border-radius:999px;padding:.22rem .7rem;font-size:.75rem;font-weight:600;border:1px solid}
.dot{width:7px;height:7px;border-radius:50%;display:inline-block}
.pagehead{margin:.1rem 0 1rem}.pagehead h1{font-size:1.55rem;margin:0;font-weight:700}.pagehead p{color:var(--muted);margin:.2rem 0 0;font-size:.9rem}
/* cards */
.card{background:linear-gradient(180deg,var(--panel) 0%,var(--panel2) 100%);border:1px solid var(--line);border-radius:14px;padding:1rem 1.15rem;box-shadow:0 8px 24px rgba(0,0,0,.28);transition:border-color .2s,transform .2s}
.card:hover{border-color:#2c3f66}
.card h4{margin:0 0 .6rem;font-size:.82rem;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);font-weight:600}
[class*="st-key-card_"]{background:linear-gradient(180deg,var(--panel) 0%,var(--panel2) 100%);border:1px solid var(--line)!important;border-radius:14px!important;padding:.9rem 1.1rem;box-shadow:0 8px 24px rgba(0,0,0,.28)}
.cardtitle{margin:0 0 .5rem;font-size:.8rem;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);font-weight:600}
.kpi{display:flex;align-items:center;gap:.85rem;min-height:84px}
.kpi .ic{width:42px;height:42px;border-radius:12px;display:flex;align-items:center;justify-content:center;flex:none}
.kpi .v{font-size:1.75rem;font-weight:700;line-height:1.05}.kpi .l{color:var(--muted);font-size:.78rem;margin-top:.15rem}
.gauge{text-align:center}.gauge .num{font-size:2.3rem;font-weight:800;margin-top:-62px;line-height:1}.gauge .sub{color:var(--muted);font-size:.8rem}
.gauge .grade{display:inline-block;margin-top:.5rem}
.sev{display:inline-block;border-radius:6px;padding:.1rem .55rem;font-size:.72rem;font-weight:700;letter-spacing:.04em;text-transform:uppercase}
.kv{display:grid;grid-template-columns:150px 1fr;gap:.35rem .9rem;font-size:.88rem}.kv div:nth-child(odd){color:var(--muted)}
.callout{border-left:3px solid var(--accent);background:rgba(34,211,238,.06);padding:.7rem .9rem;border-radius:0 10px 10px 0;font-size:.9rem;margin:.5rem 0}
.callout.warn{border-color:#eab308;background:rgba(234,179,8,.07)}
.empty{text-align:center;padding:2.2rem 1rem;color:var(--muted);border:1px dashed var(--line);border-radius:14px}
.hero{max-width:720px;margin:4rem auto;text-align:center}.hero h1{font-size:2.4rem;font-weight:800;background:linear-gradient(90deg,var(--accent),var(--accent2));-webkit-background-clip:text;-webkit-text-fill-color:transparent}
/* native widgets */
[data-testid="stMetric"]{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:.7rem 1rem}
button[kind="primary"]{background:linear-gradient(135deg,#0891b2,#4f46e5)!important;border:0!important;font-weight:600;transition:filter .15s,transform .15s}
button[kind="primary"]:hover{filter:brightness(1.15);transform:translateY(-1px)}
button[kind="secondary"]{border-color:var(--line)!important;transition:border-color .15s}button[kind="secondary"]:hover{border-color:var(--accent)!important}
[data-testid="stDataFrame"]{border:1px solid var(--line);border-radius:12px;overflow:hidden}
[data-baseweb="tab-list"]{gap:.3rem}[data-baseweb="tab"]{border-radius:8px 8px 0 0}
details{border:1px solid var(--line)!important;border-radius:12px!important;background:var(--panel2)}
@media (max-width:900px){.block-container{padding:1rem .8rem}.kv{grid-template-columns:1fr}}
</style>
"""


def sev_badge(severity: str, label: str) -> str:
    c = SEV_COLOR[severity]
    return f'<span class="sev" style="color:{c};background:{c}22;border:1px solid {c}55">{escape(label)}</span>'


def badge(text: str, color: str) -> str:
    return f'<span class="badge" style="color:{color};background:{color}1a;border-color:{color}55"><i class="dot" style="background:{color}"></i>{escape(text)}</span>'


def chip(ic: str, label: str, value: str) -> str:
    return f'<span class="chip">{icon(ic, 14)}{escape(label)} <b>{escape(value)}</b></span>'


def kpi(ic: str, label: str, value: int | str, color: str, hint: str = "") -> str:
    return (f'<div class="card kpi" title="{escape(hint)}"><div class="ic" style="color:{color};background:{color}1f">{icon(ic, 22)}</div>'
            f'<div><div class="v">{escape(str(value))}</div><div class="l">{escape(label)}</div></div></div>')


def score_color(score: int) -> str:
    return "#ef4444" if score < 40 else "#eab308" if score < 70 else "#22c55e"


def score_grade(score: int) -> str:
    return "Critical exposure" if score < 25 else "Poor" if score < 40 else "Fair" if score < 70 else "Good" if score < 90 else "Strong"


def gauge(score: int) -> str:
    """Semi-circular gauge. Arc length = score/100 of a half circle (radius 80)."""
    import math

    c = score_color(score)
    half = math.pi * 80
    on = half * max(0, min(100, score)) / 100
    return (f'<div class="card gauge" title="Account posture score: 100/(1+penalty/40); see docs"><h4>Security posture score</h4>'
            f'<svg viewBox="0 0 200 110" width="100%" style="max-width:300px" role="img" aria-label="Posture score {score} of 100">'
            f'<path d="M20 100 A80 80 0 0 1 180 100" fill="none" stroke="#1e2b47" stroke-width="14" stroke-linecap="round"/>'
            f'<path d="M20 100 A80 80 0 0 1 180 100" fill="none" stroke="{c}" stroke-width="14" stroke-linecap="round" stroke-dasharray="{on:.1f} {half:.1f}"/></svg>'
            f'<div class="num" style="color:{c}">{score}<span style="font-size:1rem;color:var(--muted)">/100</span></div>'
            f'<div class="grade">{badge(score_grade(score), c)}</div></div>')
