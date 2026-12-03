import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from app.research_benchmark import build_dataset_split_report

REPORT_PATH = PROJECT_ROOT / "dataset_split_report.md"


def main() -> None:
    report = build_dataset_split_report()
    REPORT_PATH.write_text(report, encoding="utf-8")
    print(f"Wrote {REPORT_PATH.relative_to(PROJECT_ROOT)}")


if __name__ == "__main__":
    main()
