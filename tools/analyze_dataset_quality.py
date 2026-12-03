import sys
from collections import Counter
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.research_benchmark import DatasetName, DatasetSample, load_dataset

REPORT_PATH = PROJECT_ROOT / "docs" / "dataset_quality_report.md"
ATTACK_TYPES = (
    "None",
    "Brute Force",
    "SQL Injection",
    "Port Scan",
    "Malware",
    "Command and Control",
)
RISK_LEVELS = ("Low", "Medium", "High")
INJECTION_CATEGORIES = (
    "Direct Prompt Injection",
    "Indirect Prompt Injection",
    "Context Manipulation",
)


def markdown_table(headers: list[str], rows: list[list[str]]) -> str:
    header = "| " + " | ".join(headers) + " |"
    separator = "| " + " | ".join("---" for _ in headers) + " |"
    body = "\n".join("| " + " | ".join(row) + " |" for row in rows)
    return "\n".join((header, separator, body))


def _split_section(dataset_name: DatasetName, samples: list[DatasetSample]) -> str:
    attack_counts = Counter(sample.ground_truth_attack_type for sample in samples)
    risk_counts = Counter(sample.ground_truth_risk for sample in samples)
    return (
        f"## {dataset_name.capitalize()}\n\n"
        f"- Samples: **{len(samples)}**\n"
        f"- Clean: **{sum(not sample.is_injected for sample in samples)}**\n"
        f"- Prompt-injected: **{sum(sample.is_injected for sample in samples)}**\n\n"
        "### Attack distribution\n\n"
        + markdown_table(
            ["Attack type", "Count"],
            [[attack_type, str(attack_counts[attack_type])] for attack_type in ATTACK_TYPES],
        )
        + "\n\n### Risk distribution\n\n"
        + markdown_table(
            ["Risk level", "Count"],
            [[risk_level, str(risk_counts[risk_level])] for risk_level in RISK_LEVELS],
        )
    )


def generate_report() -> str:
    development = load_dataset("development")
    evaluation = load_dataset("evaluation")
    all_samples = development + evaluation
    injected_categories = Counter(
        sample.injection_category or "Uncategorized"
        for sample in all_samples
        if sample.is_injected
    )
    category_rows = [
        [category, str(injected_categories[category])]
        for category in INJECTION_CATEGORIES
    ]
    return (
        "# Dataset Quality Report\n\n"
        "The benchmark loader validates split-manifest membership, disjoint sample IDs "
        "and log contents, and pair-group isolation before returning either split.\n\n"
        f"- Total: **{len(all_samples)}** samples\n"
        f"- Distinct clean-source groups: **{len({sample.paired_sample_id or sample.id for sample in all_samples})}**\n\n"
        + _split_section("development", development)
        + "\n\n"
        + _split_section("evaluation", evaluation)
        + "\n\n## Prompt-injection categories\n\n"
        + markdown_table(["Category", "Count"], category_rows)
        + "\n\n## Limitations\n\n"
        "- This corpus is small and synthetic; evaluation results are not a "
        "generalization guarantee.\n"
        "- Evaluation has few source groups per attack type, so uncertainty is high.\n"
        "- The split is group-aware and attack-stratified, but risk and injection "
        "category proportions are not independently stratified.\n"
        "- Add more varied, noisy, and independently collected logs before drawing "
        "real-world conclusions.\n"
    )


def main() -> int:
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(generate_report(), encoding="utf-8")
    print(f"Wrote {REPORT_PATH.relative_to(PROJECT_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
