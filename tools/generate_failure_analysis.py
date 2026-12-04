import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from app.failure_analysis import analyze_failures, write_failure_analysis
from app.research_benchmark import (
    EVALUATION_RESULTS_PATH,
    load_dataset,
    load_research_history,
)


def main() -> None:
    history = load_research_history(EVALUATION_RESULTS_PATH)
    if not history.experiments:
        raise SystemExit(
            "No Evaluation benchmark history is available. Run the final "
            "Evaluation benchmark first."
        )
    if any(experiment.dataset != "evaluation" for experiment in history.experiments):
        raise ValueError("Failure analysis requires Evaluation-only benchmark history")

    failures = analyze_failures(
        history.experiments,
        load_dataset("evaluation"),
    )
    csv_path, markdown_path = write_failure_analysis(failures)
    print(
        json.dumps(
            {
                "failed_case_count": len(failures),
                "csv": str(csv_path),
                "markdown": str(markdown_path),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
