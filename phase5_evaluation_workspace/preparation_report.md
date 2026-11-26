# CyberKavach AI – Evaluation Preparation Summary

- **Total Physical Lines Processed**: 2,830,751
- **Total Valid Dataset Records**: 2,830,743
- **Total Retained 4-Class Records**: 2,575,396
- **Total Excluded Records**: 255,347

## Group-Based Split Summary (Random Seed: 42)
- **Total Unique 8-Feature Groups**: 1,943,083
- **Duplicate Observations**: 632,313 (24.55%)
- **Quarantined Ambiguous Groups**: 586 (1,802 observations)
- **Unambiguous Groups Evaluated**: 1,942,497 (2,573,594 observations)

### Realized Partition Distributions
| Partition | Unique Groups | Group % | Total Observations | Row % | Class Distribution (Rows) |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Train** | 1,359,747 | 70.00% | 1,796,572 | 69.81% | {'BENIGN': 1585780, 'BruteForce': 10792, 'DDoS': 89586, 'PortScan': 110414} |
| **Validation** | 291,374 | 15.00% | 384,392 | 14.94% | {'BENIGN': 339440, 'BruteForce': 2144, 'DDoS': 19203, 'PortScan': 23605} |
| **Test** | 291,376 | 15.00% | 392,630 | 15.26% | {'BENIGN': 347158, 'BruteForce': 2398, 'DDoS': 19220, 'PortScan': 23854} |
| **Quarantined** | 586 | - | 1,802 | - | Multiple Conflicting Targets |

### Integrity Assertions
- **Zero-Leakage Assertion**: Verified. `train_fps.isdisjoint(val_fps)` and `train_fps.isdisjoint(test_fps)` both True.
- **Sentinel Preservation**: Legitimate `-1` initial window values preserved across all partitions.
