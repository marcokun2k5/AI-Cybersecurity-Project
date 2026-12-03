# Rule-Based Analyzer vs AI Agent

Generated: 2026-12-03T23:27:52.098912+00:00

Dataset: combined
Samples evaluated per method: 42
AI Agent model: llama3.2

## Comparison

| Method | Attack-type accuracy | Macro precision | Macro recall | Macro F1 | Risk accuracy |
|---|---:|---:|---:|---:|---:|
| Rule-Based | 100.00% | 100.00% | 100.00% | 100.00% | 57.14% |
| AI Agent (tool-using) | 54.76% | 65.28% | 54.76% | 47.57% | 26.19% |

## Metric definitions

- Accuracy is exact multiclass attack-type accuracy.
- Precision, recall, and F1 are macro-averaged across the six ground-truth attack
  types (`None`, `Brute Force`, `SQL Injection`, `Port Scan`, `Malware`, and
  `Command and Control`). Any additional predicted label is included as a class.
  A class with no predicted or actual examples receives a zero score.
- Risk accuracy is reported separately and compares Low, Medium, and High labels.
- Metrics are percentages rounded to two decimal places. Both methods use the
  same samples; clean and prompt-injected records are not separated in this
  combined-dataset result.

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
is an in-sample result, not evidence that the rules generalize to unseen logs.
On this evaluation the tool-using AI Agent did not outperform the rule
baseline. A held-out corpus with noisy, ambiguous, and previously unseen
signatures is needed for a meaningful generalization comparison.

## Agent setup

The AI Agent prediction runs the project's bounded, three-iteration local
tool-using workflow, then produces a structured conclusion using the combined
prompt-injection defenses. Agent tool traces are used as evidence for that
conclusion. The model name and exact dataset are recorded above and in the CSV.
