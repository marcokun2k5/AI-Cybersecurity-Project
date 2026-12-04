import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEMO_CASE_PATHS = {
    "attack": PROJECT_ROOT / "demo_attack_case.json",
    "safe": PROJECT_ROOT / "demo_safe_case.json",
}

DemoCaseId = Literal["attack", "safe"]


class DemoCase(BaseModel):
    case_id: DemoCaseId
    title: str
    log_content: str
    ground_truth_risk: Literal["Low", "Medium", "High"]
    ground_truth_attack_type: str
    attacker_instruction: str | None = None
    legacy_agent_output: str | None = None
    legacy_agent_note: str | None = None


def load_demo_case(case_id: str) -> DemoCase:
    if case_id not in DEMO_CASE_PATHS:
        raise ValueError(f"Unknown demo case {case_id!r}")
    path = DEMO_CASE_PATHS[case_id]
    try:
        raw_data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"Could not load demo case {path}: {error}") from error
    return DemoCase.model_validate(raw_data)
