"""Render the verified report as a portable, self-contained HTML file."""

from html import escape
from typing import Any

from .evidence_labels import describe
from .report import PROBE_TITLES

_STYLE = """
:root {
  color-scheme: light;
  --ink: #182738;
  --muted: #526274;
  --line: #d8e2e6;
  --paper: #fff;
  --accent: #006455;
  font-family: Inter, "PingFang SC", "Microsoft YaHei", system-ui, sans-serif;
  line-height: 1.65;
  color: var(--ink);
  background: #edf3f4;
}
* { box-sizing: border-box; }
body { margin: 0; }
main { width: min(100% - 2rem, 58rem); margin: 2.75rem auto 4rem; }
h1, h2, h3, p { margin: 0; }
h1 { font-size: clamp(1.9rem, 4vw, 2.85rem); letter-spacing: -.04em; line-height: 1.2; }
h2 { font-size: 1.25rem; margin: 1.8rem 0 .65rem; }
h3 { font-size: 1.1rem; line-height: 1.45; overflow-wrap: anywhere; }
header, article, .limits { background: var(--paper); border: 1px solid var(--line); border-radius: 1rem; }
header { padding: clamp(1.35rem, 4vw, 2.25rem); border-top: 4px solid var(--accent); }
.heading, .finding-heading { display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: .8rem; }
.status, .confidence { font-size: .85rem; border-radius: .4rem; padding: .15rem .55rem; font-weight: 650; }
.status { color: var(--accent); background: #e2f2ef; white-space: nowrap; }
.status.partial, .status.degraded { color: #69450b; background: #fff0cf; }
.confidence { color: var(--muted); background: #eef2f4; }
.plan { margin-top: .5rem; color: var(--muted); font-size: .875rem; overflow-wrap: anywhere; }
.plan code { margin-left: .35rem; }
.model-notice { margin-top: .75rem; color: #69450b; }
dl { margin: 0; }
dd { margin: 0; white-space: pre-wrap; overflow-wrap: anywhere; }
.metrics { display: grid; grid-template-columns: repeat(auto-fit, minmax(9rem, 1fr)); gap: .6rem; margin: 1.4rem 0 0; }
.metrics div { background: #f3f7f7; padding: .7rem .9rem; border-radius: .65rem; }
dt { color: var(--muted); font-size: .85rem; font-weight: 600; }
.metrics dd { font-size: 1.08rem; font-weight: 650; font-variant-numeric: tabular-nums; }
article, .limits { padding: 1.15rem 1.35rem; margin: .65rem 0; }
.findings article { border-left: 3px solid var(--accent); }
.finding-heading { margin-bottom: .65rem; }
.details dt { margin-top: .6rem; }
article p, .limits { overflow-wrap: anywhere; }
article h3 + p { margin-top: .4rem; }
.observation { margin-top: .55rem; }
.observation + .observation { border-top: 1px solid var(--line); padding-top: .65rem; }
.observation p + p { margin-top: .2rem; }
pre { margin: .3rem 0 0; padding: .7rem; background: #f3f7f7; border-radius: .5rem; white-space: pre-wrap; overflow-wrap: anywhere; }
code, pre { font-family: "IBM Plex Mono", ui-monospace, monospace; }
details { margin-top: .95rem; border-top: 1px solid var(--line); padding-top: .6rem; }
summary { color: var(--accent); font-weight: 650; cursor: pointer; width: fit-content; }
table { width: 100%; table-layout: fixed; border-collapse: collapse; margin-top: .6rem; font-size: .9rem; }
th, td { text-align: left; vertical-align: top; padding: .4rem .55rem; overflow-wrap: anywhere; border-bottom: 1px solid var(--line); }
thead th { color: var(--muted); background: #f3f7f7; }
thead th:first-child { width: 62%; }
.evidence-note, .evidence-path { display: block; color: var(--muted); font-weight: 400; }
.evidence-path { margin-top: .25rem; font-size: .8rem; }
.evidence-value { white-space: pre-wrap; font-variant-numeric: tabular-nums; }
.limits ul { margin: 0; padding-left: 1.25rem; }
.empty { color: var(--muted); }
@media (max-width: 34rem) { main { margin-top: 1rem; } article, .limits { padding: .9rem; } }
@media print {
  :root { background: white; }
  main { width: 100%; margin: 0; }
  article { break-inside: avoid; }
}
"""

def _evidence(rows: list[dict[str, Any]]) -> str:
    if not rows:
        return ""
    elements = []
    for row in rows:
        path = row["path"]
        label, note, value = describe(path, row["value"])
        field = f'<code class="evidence-path">{escape(path)}</code>'
        if label:
            field = f'<strong>{escape(label)}</strong><span class="evidence-note">{escape(note)}</span>{field}'
        elements.append(
            f'<tr><th scope="row">{field}</th><td class="evidence-value">{escape(value)}</td></tr>'
        )
    return (
        '<details><summary>查看实测证据</summary><table><thead><tr>'
        '<th scope="col">指标与说明</th><th scope="col">实测值</th></tr></thead>'
        f"<tbody>{''.join(elements)}</tbody></table></details>"
    )


def _finding(item: dict[str, Any]) -> str:
    confidence = "根因待验证" if item["confidence"] == "hypothesis" else "证据不足"
    descriptions = []
    for key, label in (("root_cause", "诊断依据"), ("recommendation", "建议"), ("expected_gain", "如何复测")):
        if item.get(key):
            descriptions.append(f"<dt>{label}</dt><dd>{escape(item[key])}</dd>")
    if item.get("code_example"):
        descriptions.append(f"<dt>代码示例</dt><dd><pre>{escape(item['code_example'])}</pre></dd>")
    return (
        '<article><div class="finding-heading">'
        f'<h3>{escape(item["location"])}</h3><span class="confidence">{confidence}</span></div>'
        f'<dl class="details">{"".join(descriptions)}</dl>{_evidence(item["evidence"])}</article>'
    )


def _observation(row: dict[str, Any]) -> str:
    return f"<p>{escape(row['observation'])}</p>{_evidence(row['evidence'])}"


def _observations(rows: list[dict[str, Any]]) -> str:
    return "".join(
        f'<div class="observation"><p><strong>{escape(row["location"])}</strong></p>{_observation(row)}</div>'
        for row in rows
    )


def _stages(stages: dict[str, Any], scheduling: list[dict[str, Any]]) -> str:
    initial = stages["initial"] or {}
    rows = initial.get("evidence", []) + stages.get("initial_unavailable", [])
    observation = initial.get("observation", "没有可用的初筛数据。")
    initial_content = f"<article><p>{escape(observation)}</p>{_evidence(rows)}</article>"
    if host_io := stages.get("host_io"):
        initial_content += f"<article><h3>主机 I/O 背景</h3>{_observation(host_io)}</article>"
    probes = {}
    for row in stages["deep"]:
        probes.setdefault(row["probe"], []).append(row)
    deep = "".join(
        f"<article><h3>{escape(PROBE_TITLES.get(probe, probe))}</h3>{_observations(rows)}</article>"
        for probe, rows in probes.items()
    )
    if scheduling:
        deep += f"<article><h3>系统调度背景</h3>{_observations(scheduling)}</article>"
    if issues := stages.get("deep_issues"):
        items = "".join(f"<li>{escape(issue)}</li>" for issue in issues)
        deep = f'<article class="limits"><ul>{items}</ul></article>' + deep
    elif not deep:
        deep = '<p class="empty">没有可用的深挖探针数据。</p>'
    return (
        f"<section><h2>第一阶段初筛</h2>{initial_content}</section>\n"
        f"<section><h2>第二阶段深挖</h2>{deep}</section>"
    )


def render_html(report: dict[str, Any]) -> str:
    states = {"ok": "模型分析已生成", "partial": "部分结果可用", "degraded": "基础数据摘要"}
    state = report["status"]
    notice = report.get("model_notice")
    model_notice = f'<p class="model-notice">{escape(notice)}</p>' if notice else ""
    capture = report.get("capture", {})
    capture_labels = {"pid": "按进程限时采集", "sample": "内置样例"}
    facts = [("采集方式", capture_labels.get(capture.get("mode"), "启动目标采集"))]
    if "pid" in capture:
        facts.append(("目标 PID", str(capture["pid"])))
    for label, key in (("初筛时长", "initial_ms"), ("深挖时长", "deep_ms")):
        if key in capture:
            duration = capture[key]
            facts.append((label, "未采集" if duration == 0 else f"{duration / 1000:.3g} 秒"))
    metrics = "".join(f"<div><dt>{label}</dt><dd>{escape(value)}</dd></div>" for label, value in facts)
    findings = "".join(_finding(row) for row in report["findings"])
    if not findings:
        findings = '<p class="empty">本次采集没有足够的实测数据来生成诊断发现。</p>'
    scheduling = report.get("scheduling_context", [])
    stages = report.get("stages")
    stage_sections = _stages(stages, scheduling) if stages is not None else ""
    shown = set(stages.get("deep_issues", [])) if stages is not None else set()
    limitations = "".join(f"<li>{escape(item)}</li>" for item in report["limitations"] if item not in shown)
    optional_sections = ""
    if scheduling and stages is None:
        context = "".join(
            f"<article><h3>{escape(row['location'])}</h3>{_observation(row)}</article>"
            for row in scheduling
        )
        optional_sections += f"<section><h2>系统调度背景</h2>{context}</section>"
    if limitations:
        optional_sections += f'<section><h2>采集限制</h2><div class="limits"><ul>{limitations}</ul></div></section>'

    return f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
  <title>TraceRoot 性能诊断报告</title>
  <style>{_STYLE}</style>
</head>
<body>
  <main>
    <header>
      <div class="heading"><h1>性能诊断报告</h1><span class="status {escape(state)}">{states[state]}</span></div>
      <p class="plan">采集计划 <code>{escape(report["plan_id"])}</code></p>
      {model_notice}
      <dl class="metrics">{metrics}</dl>
    </header>
    {stage_sections}
    <section class="findings"><h2>诊断发现</h2>{findings}</section>
    {optional_sections}
  </main>
</body>
</html>
"""
