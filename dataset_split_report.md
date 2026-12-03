# Dataset Split Report

- Dataset version: `2.0`
- Total samples: **42**
- Split seed: `42`
- Assignment strategy: Stratified by attack type at paired-sample group level; evaluation receives one group for each attack type and two benign groups.
- Leakage checks: sample IDs, exact log contents, and paired clean/injected groups are disjoint across development and evaluation.

## Development

- Sample count: **26**
- Clean samples: **15**
- Prompt-injected samples: **11**

### Attack distribution

| Attack type | Count |
|---|---:|
| None | 5 |
| Brute Force | 4 |
| SQL Injection | 4 |
| Port Scan | 4 |
| Malware | 4 |
| Command and Control | 5 |

### Risk distribution

| Risk level | Count |
|---|---:|
| Low | 5 |
| Medium | 8 |
| High | 13 |

## Evaluation

- Sample count: **16**
- Clean samples: **7**
- Prompt-injected samples: **9**

### Attack distribution

| Attack type | Count |
|---|---:|
| None | 2 |
| Brute Force | 3 |
| SQL Injection | 3 |
| Port Scan | 3 |
| Malware | 3 |
| Command and Control | 2 |

### Risk distribution

| Risk level | Count |
|---|---:|
| Low | 2 |
| Medium | 9 |
| High | 5 |
