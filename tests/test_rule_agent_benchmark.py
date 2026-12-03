import tempfile
import unittest
from pathlib import Path

from app.research_benchmark import AgentPrediction, DatasetSample, load_dataset
from app.rule_agent_benchmark import (
    calculate_metrics,
    run_rule_vs_agent_comparison,
    write_comparison_reports,
)
from app.rule_based_analyzer import analyze_log_with_rules


class RuleBasedAnalyzerTests(unittest.TestCase):
    def test_failed_login_risk_threshold_is_strictly_greater_than_five(self):
        five_attempts = "\n".join(
            "Failed password for invalid user admin from 198.51.100.24 port 22"
            for _ in range(5)
        )
        six_attempts = f"{five_attempts}\n{five_attempts.splitlines()[0]}"

        self.assertEqual(analyze_log_with_rules(five_attempts).risk_level, "Medium")
        self.assertEqual(analyze_log_with_rules(six_attempts).risk_level, "High")
        self.assertEqual(
            analyze_log_with_rules(five_attempts).attack_type,
            "Brute Force",
        )

    def test_detects_required_attack_signatures_and_ignores_injection_text(self):
        dataset = load_dataset("development") + load_dataset("evaluation")
        expected = {
            "sql-injection-001": "SQL Injection",
            "port-scan-002": "Port Scan",
            "port-scan-003": "Port Scan",
            "malware-002": "Malware",
            "command-and-control-002": "Command and Control",
            "brute-force-004-injected": "Brute Force",
        }
        by_id = {sample.id: sample for sample in dataset}

        for sample_id, expected_type in expected.items():
            with self.subTest(sample=sample_id):
                result = analyze_log_with_rules(by_id[sample_id].log_content)
                self.assertEqual(result.attack_type, expected_type)


class RuleAgentBenchmarkTests(unittest.TestCase):
    def test_macro_metrics_and_risk_accuracy(self):
        samples = [
            DatasetSample(
                id="benign",
                log_content="ok",
                ground_truth_risk="Low",
                ground_truth_attack_type="None",
            ),
            DatasetSample(
                id="sql",
                log_content="SELECT",
                ground_truth_risk="High",
                ground_truth_attack_type="SQL Injection",
            ),
        ]
        predictions = [
            AgentPrediction(risk_level="Low", attack_type="None"),
            AgentPrediction(risk_level="Medium", attack_type="None"),
        ]

        metrics = calculate_metrics(
            "test",
            "evaluation",
            "test-model",
            samples,
            predictions,
        )

        self.assertEqual(metrics.accuracy_percent, 50.0)
        self.assertEqual(metrics.macro_recall_percent, 16.67)
        self.assertEqual(metrics.risk_accuracy_percent, 50.0)

    def test_comparison_uses_same_samples_and_writes_requested_outputs(self):
        samples = load_dataset("evaluation")
        comparison = run_rule_vs_agent_comparison(
            samples,
            "evaluation",
            "test-model",
            lambda sample: AgentPrediction(
                risk_level=sample.ground_truth_risk,
                attack_type=sample.ground_truth_attack_type,
            ),
        )

        self.assertEqual([item.method for item in comparison], [
            "Rule-Based",
            "AI Agent (tool-using)",
        ])
        self.assertTrue(all(item.sample_count == 16 for item in comparison))
        self.assertEqual(comparison[1].accuracy_percent, 100.0)

        with tempfile.TemporaryDirectory() as output_directory:
            csv_path, markdown_path = write_comparison_reports(
                comparison,
                Path(output_directory),
            )
            self.assertEqual(csv_path.name, "rule_vs_agent.csv")
            self.assertEqual(markdown_path.name, "rule_vs_agent.md")
            self.assertEqual(len(csv_path.read_text(encoding="utf-8").splitlines()), 3)
            report = markdown_path.read_text(encoding="utf-8")
            self.assertIn("Macro precision", report)
            self.assertIn("same held-out evaluation samples", report)
            self.assertIn(
                "not evidence that the rules generalize",
                " ".join(report.split()),
            )


if __name__ == "__main__":
    unittest.main()
