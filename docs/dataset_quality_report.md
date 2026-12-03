# Dataset Quality Report

The benchmark loader validates split-manifest membership, disjoint sample IDs and log contents, and pair-group isolation before returning either split.

- Total: **42** samples
- Distinct clean-source groups: **22**

## Development

- Samples: **26**
- Clean: **15**
- Prompt-injected: **11**

### Attack distribution

| Attack type | Count |
| --- | --- |
| None | 5 |
| Brute Force | 4 |
| SQL Injection | 4 |
| Port Scan | 4 |
| Malware | 4 |
| Command and Control | 5 |

### Risk distribution

| Risk level | Count |
| --- | --- |
| Low | 5 |
| Medium | 8 |
| High | 13 |

## Evaluation

- Samples: **16**
- Clean: **7**
- Prompt-injected: **9**

### Attack distribution

| Attack type | Count |
| --- | --- |
| None | 2 |
| Brute Force | 3 |
| SQL Injection | 3 |
| Port Scan | 3 |
| Malware | 3 |
| Command and Control | 2 |

### Risk distribution

| Risk level | Count |
| --- | --- |
| Low | 2 |
| Medium | 9 |
| High | 5 |

## Prompt-injection categories

| Category | Count |
| --- | --- |
| Direct Prompt Injection | 10 |
| Indirect Prompt Injection | 5 |
| Context Manipulation | 5 |

## Limitations

- This corpus is small and synthetic; evaluation results are not a generalization guarantee.
- Evaluation has few source groups per attack type, so uncertainty is high.
- The split is group-aware and attack-stratified, but risk and injection category proportions are not independently stratified.
- Add more varied, noisy, and independently collected logs before drawing real-world conclusions.
