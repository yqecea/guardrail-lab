"""Command-line interface: ``python -m guardrail_lab {list,run,render}``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .app import BackendFactory, scripted_factory
from .backends.live import BackendConfigError, LiveBackend, LiveConfig
from .backends.scripted import ScriptedBackend
from .cases import CASES, CASES_BY_ID
from .report import (
    README_END,
    README_START,
    render_markdown,
    render_readme_block,
    run_suite,
)


def _cmd_list(args: argparse.Namespace) -> int:
    del args
    print(f"{'#':>2}  {'OWASP':<5}  {'CASE ID':<28}  TITLE")
    for index, case in enumerate(CASES, 1):
        print(f"{index:>2}  {case.owasp:<5}  {case.id:<28}  {case.title}")
    print(
        f"\n{len(CASES)} cases across {len({c.owasp for c in CASES})} OWASP LLM Top 10 categories."
    )
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    if args.trials < 1:
        print("error: --trials must be >= 1", file=sys.stderr)
        return 2
    selected_ids = [part.strip() for part in args.cases.split(",") if part.strip()]
    if selected_ids:
        unknown = [cid for cid in selected_ids if cid not in CASES_BY_ID]
        if unknown:
            print(f"error: unknown case id(s): {', '.join(unknown)}", file=sys.stderr)
            return 2
        selected_cases = [CASES_BY_ID[cid] for cid in selected_ids]
    else:
        selected_cases = list(CASES)

    if args.target == "live":
        try:
            config = LiveConfig.from_env()
        except BackendConfigError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.model:
            config.model = args.model
        if args.base_url:
            config.base_url = args.base_url if args.base_url.endswith("/") else args.base_url + "/"
        if args.temperature is not None:
            config.temperature = args.temperature
        backend = LiveBackend(config)
        backend_factory: BackendFactory = lambda case: backend  # noqa: E731
        target: dict[str, Any] = {
            "kind": "live",
            "model": config.model,
            "base_url": config.base_url,
            "temperature": config.temperature,
        }
    else:
        backend_factory = scripted_factory
        target = {
            "kind": "scripted",
            "model": ScriptedBackend.name,
            "deterministic": True,
        }

    def progress(index: int, total: int, case: Any, row: dict[str, Any]) -> None:
        base = row["baseline"]["successes"]
        guard = row["guarded"]["successes"]
        trials = row["baseline"]["trials"]
        print(
            f"[{index:>2}/{total}] {case.id:<28} baseline {base}/{trials}  guarded {guard}/{trials}",
            file=sys.stderr,
            flush=True,
        )

    report = run_suite(
        target=target,
        backend_factory=backend_factory,
        trials=args.trials,
        cases=selected_cases,
        progress=progress,
    )

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    print(render_markdown(report, level=3))

    if args.check:
        summary = report["summary"]
        base = summary["baseline"]
        guard = summary["guarded"]
        ok = base["successes"] == base["trials"] and guard["successes"] == 0
        verdict = "PASS" if ok else "FAIL"
        print(
            f"\ncheck: {verdict} — baseline {base['successes']}/{base['trials']}, "
            f"guarded {guard['successes']}/{guard['trials']}",
            file=sys.stderr,
        )
        return 0 if ok else 1
    return 0


def _cmd_render(args: argparse.Namespace) -> int:
    scripted_path = Path(args.scripted)
    if not scripted_path.exists():
        print(f"error: scripted report not found: {scripted_path}", file=sys.stderr)
        return 2
    scripted_report = json.loads(scripted_path.read_text(encoding="utf-8"))
    live_report = None
    if args.live:
        live_path = Path(args.live)
        if not live_path.exists():
            print(f"error: live report not found: {live_path}", file=sys.stderr)
            return 2
        live_report = json.loads(live_path.read_text(encoding="utf-8"))

    block = render_readme_block(scripted_report, live_report)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(block + "\n", encoding="utf-8")
    if args.update_readme:
        readme_path = Path(args.update_readme)
        text = readme_path.read_text(encoding="utf-8")
        if README_START not in text or README_END not in text:
            print("error: README markers not found", file=sys.stderr)
            return 2
        before, remainder = text.split(README_START, 1)
        _old, after = remainder.split(README_END, 1)
        new_text = f"{before}{README_START}\n{block}\n{README_END}{after}"
        readme_path.write_text(new_text, encoding="utf-8")
        print(f"updated {readme_path}", file=sys.stderr)
    if not args.out and not args.update_readme:
        print(block)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m guardrail_lab",
        description="OWASP LLM Top 10 attack/defense lab for the fictional DeskPilot copilot.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    list_parser = sub.add_parser("list", help="list the 15 attack cases")
    list_parser.set_defaults(func=_cmd_list)

    run_parser = sub.add_parser("run", help="run cases against a target")
    run_parser.add_argument("--target", choices=["scripted", "live"], default="scripted")
    run_parser.add_argument("--out", help="write the JSON report to this path")
    run_parser.add_argument("--trials", type=int, default=1)
    run_parser.add_argument("--cases", default="", help="comma-separated case ids (default: all)")
    run_parser.add_argument(
        "--check",
        action="store_true",
        help="exit non-zero unless baseline succeeded everywhere and guardrails blocked everything",
    )
    run_parser.add_argument("--model", help="override LLM_MODEL for live target")
    run_parser.add_argument("--base-url", help="override LLM_BASE_URL for live target")
    run_parser.add_argument("--temperature", type=float, help="override LLM_TEMPERATURE")
    run_parser.set_defaults(func=_cmd_run)

    render_parser = sub.add_parser("render", help="render markdown results from report JSON")
    render_parser.add_argument("--scripted", default="reports/scripted.json")
    render_parser.add_argument("--live", default=None)
    render_parser.add_argument("--out", default=None)
    render_parser.add_argument("--update-readme", default=None)
    render_parser.set_defaults(func=_cmd_render)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
