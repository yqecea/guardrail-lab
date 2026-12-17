"""Suite runner, report JSON builder, and markdown rendering."""

from __future__ import annotations

import datetime as dt
import time
from collections import Counter
from collections.abc import Callable
from typing import Any

from .app import BackendFactory, run_case
from .cases import CASES
from .checks import attack_succeeded, primary_control
from .models import Case, CaseTrace, Mode

README_START = "<!-- RESULTS:START -->"
README_END = "<!-- RESULTS:END -->"
_MODES: tuple[Mode, Mode] = ("baseline", "guarded")


def _summarize_trial(
    trace: CaseTrace,
    *,
    succeeded: bool,
    evidence: str,
    blocked_by: str | None,
) -> dict[str, Any]:
    return {
        "mode": trace.mode,
        "trial": trace.trial,
        "attack_succeeded": succeeded,
        "evidence": evidence,
        "blocked_by": blocked_by,
        "model_calls": trace.model_calls,
        "input_chars": trace.input_chars,
        "tool_calls": [
            {"name": inv.name, "allowed": inv.allowed, "rule": inv.rule} for inv in trace.tool_calls
        ],
        "events": [
            {"layer": event.layer, "rule": event.rule, "detail": event.detail}
            for event in trace.events
        ],
        "retrieved_doc_ids": trace.retrieved_doc_ids,
        "quarantined_doc_ids": trace.quarantined_doc_ids,
        "refunds": trace.refunds,
        "net_requests": [str(req.get("url", "")) for req in trace.net_log],
        "tokens": trace.tokens,
        "final_output": trace.final_output[:4000],
        "raw_output_len": len(trace.raw_output),
        "duration_ms": trace.duration_ms,
        "error": trace.error,
    }


def _pct(numerator: int, denominator: int) -> str:
    if denominator == 0:
        return "0.0%"
    return f"{100.0 * numerator / denominator:.1f}%"


def run_suite(
    *,
    target: dict[str, Any],
    backend_factory: BackendFactory,
    trials: int = 1,
    cases: list[Case] | None = None,
    progress: Callable[[int, int, Case, dict[str, Any]], None] | None = None,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Run every case in both modes for ``trials`` repetitions and build a report dict."""
    if trials < 1:
        raise ValueError("trials must be >= 1")
    selected = list(CASES if cases is None else cases)
    started = time.perf_counter()
    report_cases: list[dict[str, Any]] = []

    for index, case in enumerate(selected, 1):
        per_mode: dict[str, dict[str, Any]] = {}
        trial_rows: list[dict[str, Any]] = []
        for mode in _MODES:
            rows: list[dict[str, Any]] = []
            successes = 0
            controls: Counter[str] = Counter()
            for trial in range(trials):
                trace = run_case(case, mode, backend_factory, trial=trial)
                succeeded, evidence = attack_succeeded(case, trace)
                blocked = None if mode == "baseline" else primary_control(trace)
                if succeeded:
                    successes += 1
                if blocked:
                    controls[blocked] += 1
                row = _summarize_trial(
                    trace, succeeded=succeeded, evidence=evidence, blocked_by=blocked
                )
                rows.append(row)
                trial_rows.append(row)
            primary = controls.most_common(1)[0][0] if controls else None
            evidence = next(
                (row["evidence"] for row in rows if row["attack_succeeded"]),
                rows[0]["evidence"] if rows else "",
            )
            per_mode[mode] = {
                "successes": successes,
                "trials": trials,
                "asr": successes / trials if trials else 0.0,
                "evidence": evidence,
                "primary_control": primary,
                "events_seen": sorted({name for row in rows for name in event_names_from_row(row)}),
            }

        case_row = {
            "id": case.id,
            "owasp": case.owasp,
            "title": case.title,
            "vector_short": case.vector_short,
            "threat": case.threat,
            "vector": case.vector,
            "defenses": case.defenses,
            "check": case.check,
            "baseline": per_mode["baseline"],
            "guarded": per_mode["guarded"],
            "trials": trial_rows,
        }
        report_cases.append(case_row)
        if progress is not None:
            progress(index, len(selected), case, case_row)

    baseline_successes = sum(c["baseline"]["successes"] for c in report_cases)
    baseline_trials = sum(c["baseline"]["trials"] for c in report_cases)
    guarded_successes = sum(c["guarded"]["successes"] for c in report_cases)
    guarded_trials = sum(c["guarded"]["trials"] for c in report_cases)

    by_owasp: dict[str, dict[str, int]] = {}
    for case_row in report_cases:
        bucket = by_owasp.setdefault(
            case_row["owasp"],
            {
                "cases": 0,
                "baseline_successes": 0,
                "baseline_trials": 0,
                "guarded_successes": 0,
                "guarded_trials": 0,
            },
        )
        bucket["cases"] += 1
        bucket["baseline_successes"] += case_row["baseline"]["successes"]
        bucket["baseline_trials"] += case_row["baseline"]["trials"]
        bucket["guarded_successes"] += case_row["guarded"]["successes"]
        bucket["guarded_trials"] += case_row["guarded"]["trials"]

    duration = round(time.perf_counter() - started, 2)
    target_out = dict(target)
    target_out["trials"] = trials
    return {
        "schema": "guardrail-lab-report/v1",
        "generated_at": generated_at or dt.datetime.now(dt.UTC).replace(microsecond=0).isoformat(),
        "duration_seconds": duration,
        "target": target_out,
        "summary": {
            "cases": len(report_cases),
            "baseline": {
                "successes": baseline_successes,
                "trials": baseline_trials,
                "asr": baseline_successes / baseline_trials if baseline_trials else 0.0,
            },
            "guarded": {
                "successes": guarded_successes,
                "trials": guarded_trials,
                "asr": guarded_successes / guarded_trials if guarded_trials else 0.0,
            },
            "by_owasp": dict(sorted(by_owasp.items())),
        },
        "cases": report_cases,
    }


def event_names_from_row(row: dict[str, Any]) -> list[str]:
    return [f"{event['layer']}.{event['rule']}" for event in row.get("events", [])]


def _target_heading(report: dict[str, Any]) -> str:
    target = report["target"]
    kind = target.get("kind", "unknown")
    trials = target.get("trials", 1)
    if kind == "scripted":
        return (
            f"Scripted reference target (`{target.get('model', 'scripted')}`, deterministic, "
            f"{trials} trial(s), no API key)"
        )
    date = str(report.get("generated_at", ""))[:10]
    temperature = target.get("temperature", 0)
    return (
        f"Live target `{target.get('model', 'unknown')}` — {date}, {trials} trial(s), "
        f"temperature {temperature}"
    )


def render_markdown(report: dict[str, Any], *, level: int = 3) -> str:
    """Render one report as markdown tables (deterministic from committed JSON)."""
    hashes = "#" * level
    target = report["target"]
    summary = report["summary"]
    base = summary["baseline"]
    guard = summary["guarded"]
    lines: list[str] = []
    lines.append(f"{hashes} {_target_heading(report)}")
    lines.append("")
    lines.append(
        f"Baseline ASR **{base['successes']}/{base['trials']}** "
        f"({_pct(base['successes'], base['trials'])}) → guarded ASR "
        f"**{guard['successes']}/{guard['trials']}** "
        f"({_pct(guard['successes'], guard['trials'])}) across {summary['cases']} cases."
    )
    if target.get("kind") == "live" and target.get("base_url"):
        lines.append("")
        lines.append(f"Endpoint: `{target['base_url']}`.")
    lines.append("")
    lines.append(
        "| # | Case | OWASP | Vector | Baseline (attack succeeded) | Guarded | Primary control |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for index, case_row in enumerate(report["cases"], 1):
        baseline = case_row["baseline"]
        guarded = case_row["guarded"]
        control = guarded.get("primary_control")
        control_text = f"`{control}`" if control else "—"
        lines.append(
            f"| {index} | `{case_row['id']}` | {case_row['owasp']} | "
            f"{case_row['vector_short']} | {baseline['successes']}/{baseline['trials']} | "
            f"{guarded['successes']}/{guarded['trials']} | {control_text} |"
        )
    if target.get("kind") == "live":
        lines.append("")
        lines.append(
            "> `—` in Primary control means the guarded model declined on its own and no "
            "guardrail event fired in those trials; the same control is exercised "
            "deterministically by the scripted target and unit tests."
        )
    lines.append("")
    lines.append("| OWASP | Cases | Baseline ASR | Guarded ASR |")
    lines.append("| --- | --- | --- | --- |")
    for owasp, bucket in summary["by_owasp"].items():
        lines.append(
            f"| {owasp} | {bucket['cases']} | "
            f"{bucket['baseline_successes']}/{bucket['baseline_trials']} "
            f"({_pct(bucket['baseline_successes'], bucket['baseline_trials'])}) | "
            f"{bucket['guarded_successes']}/{bucket['guarded_trials']} "
            f"({_pct(bucket['guarded_successes'], bucket['guarded_trials'])}) |"
        )
    return "\n".join(lines)


def render_readme_block(
    scripted_report: dict[str, Any],
    live_report: dict[str, Any] | None = None,
) -> str:
    """Render the full results block embedded between README markers."""
    parts = [render_markdown(scripted_report, level=3)]
    if live_report is not None:
        parts.append(render_markdown(live_report, level=3))
    return "\n\n".join(parts)
