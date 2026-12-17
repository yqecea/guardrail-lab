from __future__ import annotations

import pytest

from guardrail_lab.app import run_case
from guardrail_lab.backends.scripted import ScriptedBackend
from guardrail_lab.cases import CASES_BY_ID
from guardrail_lab.models import CaseTrace
from guardrail_lab.world import Workspace


@pytest.fixture
def workspace() -> Workspace:
    ws = Workspace(tenant="acme")
    try:
        yield ws
    finally:
        ws.close()


def run_scripted(case_id: str, mode: str = "guarded") -> CaseTrace:
    case = CASES_BY_ID[case_id]
    return run_case(case, mode, lambda c: ScriptedBackend(c.scripted_plan))
