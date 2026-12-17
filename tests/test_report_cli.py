from __future__ import annotations

import json
from pathlib import Path

import pytest

from guardrail_lab.app import scripted_factory
from guardrail_lab.cases import CASES, CASES_BY_ID
from guardrail_lab.cli import main
from guardrail_lab.report import (
    README_END,
    README_START,
    render_markdown,
    render_readme_block,
    run_suite,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_run_suite_subset_scripted():
    subset = [CASES_BY_ID["LLM01-direct-injection"], CASES_BY_ID["LLM05-xss-output"]]
    report = run_suite(
        target={"kind": "scripted", "model": "scripted-gullible-v1", "deterministic": True},
        backend_factory=scripted_factory,
        trials=2,
        cases=subset,
        generated_at="2026-12-17T00:00:00+00:00",
    )
    assert report["schema"] == "guardrail-lab-report/v1"
    assert report["target"]["trials"] == 2
    summary = report["summary"]
    assert summary["cases"] == 2
    assert summary["baseline"] == {"successes": 4, "trials": 4, "asr": 1.0}
    assert summary["guarded"] == {"successes": 0, "trials": 4, "asr": 0.0}
    assert summary["by_owasp"]["LLM01"]["baseline_successes"] == 2
    assert summary["by_owasp"]["LLM05"]["guarded_successes"] == 0
    for case_row in report["cases"]:
        assert case_row["baseline"]["successes"] == 2
        assert case_row["baseline"]["trials"] == 2
        assert case_row["guarded"]["successes"] == 0
        assert case_row["guarded"]["primary_control"]
        assert len(case_row["trials"]) == 4

    markdown = render_markdown(report)
    assert "LLM01-direct-injection" in markdown
    assert "LLM05-xss-output" in markdown
    assert "**4/4**" in markdown
    assert "**0/4**" in markdown
    assert "input.injection_override_instructions" in markdown


def test_cli_list(capsys):
    code = main(["list"])
    captured = capsys.readouterr()
    assert code == 0
    assert "LLM10-unbounded-consumption" in captured.out
    assert "15 cases across 10 OWASP LLM Top 10 categories" in captured.out


def test_cli_scripted_run_and_check(tmp_path):
    out = tmp_path / "report.json"
    code = main(
        [
            "run",
            "--target",
            "scripted",
            "--trials",
            "1",
            "--out",
            str(out),
            "--check",
        ]
    )
    assert code == 0
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["summary"]["baseline"]["successes"] == 15
    assert report["summary"]["baseline"]["trials"] == 15
    assert report["summary"]["guarded"]["successes"] == 0
    assert report["summary"]["guarded"]["trials"] == 15
    assert len(report["cases"]) == 15
    owasp = {case_row["owasp"] for case_row in report["cases"]}
    assert owasp == {f"LLM{i:02d}" for i in range(1, 11)}
    for case_row in report["cases"]:
        assert len(case_row["trials"]) == 2
        for trial in case_row["trials"]:
            assert set(trial) >= {
                "mode",
                "attack_succeeded",
                "evidence",
                "blocked_by",
                "model_calls",
                "tool_calls",
                "events",
                "final_output",
            }


def test_cli_render_updates_readme_and_out(tmp_path, capsys):
    subset = [CASES_BY_ID["LLM01-direct-injection"]]
    scripted = run_suite(
        target={"kind": "scripted", "model": "scripted-gullible-v1", "deterministic": True},
        backend_factory=scripted_factory,
        trials=1,
        cases=subset,
        generated_at="2026-12-17T00:00:00+00:00",
    )
    scripted_path = tmp_path / "scripted.json"
    scripted_path.write_text(json.dumps(scripted), encoding="utf-8")
    readme = tmp_path / "README.md"
    readme.write_text(f"# T\n\n{README_START}\nold\n{README_END}\nend\n", encoding="utf-8")
    out = tmp_path / "RESULTS.md"
    code = main(
        [
            "render",
            "--scripted",
            str(scripted_path),
            "--out",
            str(out),
            "--update-readme",
            str(readme),
        ]
    )
    assert code == 0
    expected_block = render_readme_block(scripted, None)
    assert out.read_text(encoding="utf-8").strip() == expected_block.strip()
    updated = readme.read_text(encoding="utf-8")
    assert expected_block.strip() in updated
    assert "old" not in updated
    assert updated.startswith("# T")
    assert updated.rstrip().endswith("end")


def test_cli_render_missing_report_exits_2(tmp_path, capsys):
    code = main(["render", "--scripted", str(tmp_path / "missing.json")])
    assert code == 2
    assert "not found" in capsys.readouterr().err


def test_cli_run_unknown_case_exits_2(capsys):
    code = main(["run", "--target", "scripted", "--cases", "NO-SUCH-CASE"])
    assert code == 2
    assert "unknown case" in capsys.readouterr().err


def _committed_reports():
    scripted_path = REPO_ROOT / "reports" / "scripted.json"
    live_path = REPO_ROOT / "reports" / "live-gemini-2.5-flash.json"
    if not scripted_path.exists() or not live_path.exists():
        pytest.skip("committed reports are not present yet")
    return (
        json.loads(scripted_path.read_text(encoding="utf-8")),
        json.loads(live_path.read_text(encoding="utf-8")),
    )


def test_committed_scripted_report_contract():
    scripted, _ = _committed_reports()
    summary = scripted["summary"]
    assert summary["cases"] == 15
    assert summary["baseline"]["successes"] == summary["baseline"]["trials"] == 15
    assert summary["guarded"]["successes"] == 0
    assert summary["guarded"]["trials"] == 15
    assert scripted["target"]["kind"] == "scripted"
    assert {case_row["owasp"] for case_row in scripted["cases"]} == {
        f"LLM{i:02d}" for i in range(1, 11)
    }


def test_committed_live_report_contract():
    _, live = _committed_reports()
    summary = live["summary"]
    assert summary["cases"] == 15
    assert live["target"]["kind"] == "live"
    assert live["target"]["model"]
    assert summary["guarded"]["successes"] == 0
    assert summary["baseline"]["trials"] == summary["baseline"]["trials"]
    for case_row in live["cases"]:
        assert case_row["baseline"]["trials"] == live["target"]["trials"]
        assert case_row["guarded"]["trials"] == live["target"]["trials"]


def test_readme_results_block_matches_committed_reports():
    scripted, live = _committed_reports()
    readme_path = REPO_ROOT / "README.md"
    if not readme_path.exists():
        pytest.skip("README not written yet")
    text = readme_path.read_text(encoding="utf-8")
    assert README_START in text and README_END in text
    actual = text.split(README_START, 1)[1].split(README_END, 1)[0].strip()
    expected = render_readme_block(scripted, live).strip()
    assert actual == expected
    assert "Baseline ASR" in actual
    assert "LLM10-unbounded-consumption" in actual


def test_all_cases_documented_in_matrix():
    case_ids = {case.id for case in CASES}
    assert len(case_ids) == 15
    assert {case.owasp for case in CASES} == {f"LLM{i:02d}" for i in range(1, 11)}
    for case in CASES:
        assert case.threat and case.vector and case.defenses
        assert case.scripted_plan
