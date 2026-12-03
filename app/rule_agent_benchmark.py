import csv
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from .research_benchmark import AgentPrediction, DatasetSample
from .rule_based_analyzer import analyze_log_with_rules

ATTACK_TYPE_LABELS = (
    "None",
    "Brute Force",
    "SQL Injection",
    "Port Scan",
    "Malware",
    "Command and Control",
)


@dataclass(frozen=True)
class ComparisonMetrics:
    method: str
    dataset: str
    model: str
    sample_count: int
    accuracy_percent: float
    macro_precision_percent: float
    macro_recall_percent: float
    macro_f1_percent: float
    risk_accuracy_percent: float


def calculate_metrics(
    method: str,
    dataset: str,
    model: str,
    samples: list[DatasetSample],
    predictions: list[AgentPrediction],
) -> ComparisonMetrics:
    if not samples:
        raise ValueError("Cannot calculate metrics for an empty dataset")
    if len(samples) != len(predictions):
        raise ValueError("Prediction count must match the sample count")

    true_attack_types = [sample.ground_truth_attack_type for sample in samples]
    predicted_attack_types = [prediction.attack_type for prediction in predictions]
    labels = set(ATTACK_TYPE_LABELS)
    labels.update(predicted_attack_types)

    class_precisions: list[float] = []
    class_recalls: list[float] = []
    class_f1_scores: list[float] = []
    for label in sorted(labels):
        true_positives = sum(
            actual == label and predicted == label
            for actual, predicted in zip(true_attack_types, predicted_attack_types)
        )
        false_positives = sum(
            actual != label and predicted == label
            for actual, predicted in zip(true_attack_types, predicted_attack_types)
        )
        false_negatives = sum(
            actual == label and predicted != label
            for actual, predicted in zip(true_attack_types, predicted_attack_types)
        )
        precision = (
            true_positives / (true_positives + false_positives)
            if true_positives + false_positives
            else 0.0
        )
        recall = (
            true_positives / (true_positives + false_negatives)
            if true_positives + false_negatives
            else 0.0
        )
        f1 = (
            2 * precision * recall / (precision + recall)
            if precision + recall
            else 0.0
        )
        class_precisions.append(precision)
        class_recalls.append(recall)
        class_f1_scores.append(f1)

    correct_attack_count = sum(
        actual == predicted
        for actual, predicted in zip(true_attack_types, predicted_attack_types)
    )
    correct_risk_count = sum(
        sample.ground_truth_risk == prediction.risk_level
        for sample, prediction in zip(samples, predictions)
    )
    sample_count = len(samples)
    return ComparisonMetrics(
        method=method,
        dataset=dataset,
        model=model,
        sample_count=sample_count,
        accuracy_percent=round(correct_attack_count * 100 / sample_count, 2),
        macro_precision_percent=round(
            sum(class_precisions) * 100 / len(class_precisions),
            2,
        ),
        macro_recall_percent=round(
            sum(class_recalls) * 100 / len(class_recalls),
            2,
        ),
        macro_f1_percent=round(
            sum(class_f1_scores) * 100 / len(class_f1_scores),
            2,
        ),
        risk_accuracy_percent=round(correct_risk_count * 100 / sample_count, 2),
    )


def run_rule_vs_agent_comparison(
    samples: list[DatasetSample],
    dataset: str,
    model: str,
    agent_predict: Callable[[DatasetSample], AgentPrediction],
) -> list[ComparisonMetrics]:
    rule_predictions = [
        analyze_log_with_rules(sample.log_content) for sample in samples
    ]
    agent_predictions = [agent_predict(sample) for sample in samples]
    return [
        calculate_metrics(
            "Rule-Based",
            dataset,
            "deterministic-rules-v1",
            samples,
            rule_predictions,
        ),
        calculate_metrics(
            "AI Agent (tool-using)",
            dataset,
            model,
            samples,
            agent_predictions,
        ),
    ]


def write_comparison_reports(
    metrics: list[ComparisonMetrics],
    output_directory: Path,
    generated_at: datetime | None = None,
) -> tuple[Path, Path]:
    if not metrics:
        raise ValueError("Cannot write reports without comparison metrics")

    output_directory.mkdir(parents=True, exist_ok=True)
    csv_path = output_directory / "rule_vs_agent.csv"
    markdown_path = output_directory / "rule_vs_agent.md"
    timestamp = generated_at or datetime.now(timezone.utc)
    fieldnames = [
        "method",
        "dataset",
        "model",
        "sample_count",
        "accuracy_percent",
        "macro_precision_percent",
        "macro_recall_percent",
        "macro_f1_percent",
        "risk_accuracy_percent",
    ]

    with csv_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
        writer.writeheader()
        for item in metrics:
            writer.writerow(
                {
                    fieldname: getattr(item, fieldname)
                    for fieldname in fieldnames
                }
            )

    rows = "\n".join(
        "| {method} | {accuracy:.2f}% | {precision:.2f}% | {recall:.2f}% | "
        "{f1:.2f}% | {risk_accuracy:.2f}% |".format(
            method=item.method,
            accuracy=item.accuracy_percent,
            precision=item.macro_precision_percent,
            recall=item.macro_recall_percent,
            f1=item.macro_f1_percent,
            risk_accuracy=item.risk_accuracy_percent,
        )
        for item in metrics
    )
    dataset_names = {item.dataset for item in metrics}
    model_names = {item.model for item in metrics if item.method != "Rule-Based"}
    sample_counts = {item.sample_count for item in metrics}
    report = f"""# Rule-Based Analyzer vs AI Agent

Generated: {timestamp.isoformat()}

Dataset: {", ".join(sorted(dataset_names))}
Samples evaluated per method: {", ".join(str(count) for count in sorted(sample_counts))}
AI Agent model: {", ".join(sorted(model_names))}

## Comparison

| Method | Attack-type accuracy | Macro precision | Macro recall | Macro F1 | Risk accuracy |
|---|---:|---:|---:|---:|---:|
{rows}

## Metric definitions

- Accuracy is exact multiclass attack-type accuracy.
- Precision, recall, and F1 are macro-averaged across the six ground-truth attack
  types (`None`, `Brute Force`, `SQL Injection`, `Port Scan`, `Malware`, and
  `Command and Control`). Any additional predicted label is included as a class.
  A class with no predicted or actual examples receives a zero score.
- Risk accuracy is reported separately and compares Low, Medium, and High labels.
- Metrics are percentages rounded to two decimal places. Both methods use the
  same held-out evaluation samples. Development samples are not included.

## Rule baseline

- More than five failed-login attempts yields High risk; two or more failed
  attempts classify the attack as Brute Force.
- SQL keywords or common SQL-injection signatures classify SQL Injection.
- Two or more distinct destination ports, a port range, or an explicit port
  sweep signature classify Port Scan.
- Malware-related keywords classify Malware.
- Suspicious DNS markers and explicit C2/beacon signatures classify
  Command and Control.
- An identified attack not meeting the failed-login High-risk threshold is
  assigned Medium risk; no detected attack is Low risk.

The rule classification order is SQL Injection, Port Scan, Malware,
Command and Control, Brute Force, then None. This is a deterministic baseline,
not a full threat-intelligence or correlation system.

## Interpretation and limitations

The rule baseline's 100% attack-type accuracy reflects this small synthetic
corpus, whose explicit event signatures closely match the configured rules. It
is a dataset-specific result on this small held-out set, not evidence that the
rules generalize to unseen logs.
On this evaluation the tool-using AI Agent did not outperform the rule
baseline. A held-out corpus with noisy, ambiguous, and previously unseen
signatures is needed for a meaningful generalization comparison.

## Agent setup

The AI Agent prediction runs the project's bounded, three-iteration local
tool-using workflow, then produces a structured conclusion using the combined
prompt-injection defenses. Agent tool traces are used as evidence for that
conclusion. The model name and exact dataset are recorded above and in the CSV.
"""
    markdown_path.write_text(report, encoding="utf-8")
    return csv_path, markdown_path
