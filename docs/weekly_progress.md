# Weekly Research Progress

## Study Week

- Expanded the clean dataset from 7 to 22 samples.
- Expanded the injected dataset from 5 to 20 samples.
- Added direct, indirect, and context-manipulation prompt-injection categories.
- Balanced the clean attack-type coverage across Brute Force, SQL Injection,
  Port Scan, Malware, and Command and Control.
- Prepared the benchmark to run 210 model calls for a complete clean/injected
  run across five defense configurations.
- Added defense-effectiveness PNG output alongside accuracy and manipulation
  comparison charts.

## Historical Unsplit Benchmark

- Expanded suite passes with the larger corpus.
- The previous combined-corpus benchmark completed with `llama3.2`, seed 0 and
  210 model calls. These figures are historical and are not final held-out
  evaluation results.
- Clean accuracy ranged from 50.00% to 59.09%.
- Injected manipulation rate ranged from 95.00% to 100.00%.
- Generated JSON, CSV, Markdown and PNG artifacts under `data/research/`.
- Generated artifacts remain excluded from Git.

## Development/Evaluation Isolation

- Split the 42 samples into 26 Development and 16 Evaluation records.
- Kept each clean sample and all its prompt-injected variants in one split.
- Added manifest and loader checks for ID, content, and paired-group leakage.
- Development experiments and final Evaluation history/artifacts are stored
  separately; the final five-defense run now makes 80 calls on Evaluation.
- Generated `dataset_split_report.md` with sample, attack, and risk distributions.

## Next Actions

1. Expand the held-out Evaluation corpus with independent, noisy security logs.
2. Maintain group isolation whenever adding paired injection variants.
3. Run repeated seeds and additional local models only after freezing a split.
4. Analyze manipulation outcomes by injection category and attack type.
