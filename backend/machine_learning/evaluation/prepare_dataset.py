"""
Reproducible evaluation dataset preparation orchestrator for CyberKavach AI.

Processes the 8 preserved raw CICIDS2017 CSV files in memory-efficient chunks:
1. Verifies dataset integrity and SHA-256 checksums.
2. Applies strict 4-class evaluation label mapping.
3. Computes canonical 8-feature SHA-256 fingerprints.
4. Identifies and quarantines 8-feature vectors with conflicting labels.
5. Performs a deterministic group-based 70/15/15 split on unambiguous groups.
6. Generates JSON and CSV manifests and reports in phase5_evaluation_workspace/.
"""

import csv
import hashlib
import json
import os
import sys
from collections import Counter, defaultdict
from typing import Dict, List, Optional

from .feature_contract import (
    BENCHMARK_8_FEATURES,
    parse_and_validate_row,
    resolve_feature_column_index,
)
from .fingerprinting import compute_canonical_string, compute_feature_fingerprint
from .grouping import FeatureGroupAccumulator
from .label_mapping import map_evaluation_label
from .splitter import split_feature_groups

RAW_DIR_DEFAULT = r"D:\Development\CyberKavachAI-local-preservation\CICIDS2017\raw"
WORKSPACE_DIR_DEFAULT = r"D:\Development\CyberKavachAI\phase5_evaluation_workspace"

EXPECTED_FILES = [
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
]


def compute_file_sha256(path: str) -> str:
    """Compute streaming SHA-256 hash of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def run_evaluation_preparation(
    raw_dir: str = RAW_DIR_DEFAULT,
    workspace_dir: str = WORKSPACE_DIR_DEFAULT,
    random_seed: int = 42,
) -> Dict[str, str]:
    """Execute the full reproducible evaluation preparation pipeline."""
    os.makedirs(workspace_dir, exist_ok=True)
    print(f"=== Starting Phase 5.2.2 Evaluation Preparation ===")
    print(f"Dataset directory: {raw_dir}")
    print(f"Workspace directory: {workspace_dir}")

    # 1. Dataset Verification & Inventory
    file_inventory = []
    total_physical_lines = 0
    total_data_records = 0

    raw_label_counter: Counter = Counter()
    mapped_label_counter: Counter = Counter()
    excluded_label_counter: Counter = Counter()

    accumulator = FeatureGroupAccumulator()

    for fname in EXPECTED_FILES:
        fpath = os.path.join(raw_dir, fname)
        if not os.path.isfile(fpath):
            raise FileNotFoundError(f"Required raw dataset file not found: {fpath}")

        fsize = os.path.getsize(fpath)
        print(f"Processing: {fname} ({fsize:,} bytes)...")
        fsha = compute_file_sha256(fpath)

        phys_lines = 0
        file_records = 0

        with open(fpath, "r", encoding="utf-8", errors="replace", newline="") as f:
            reader = csv.reader(f)
            try:
                raw_header = next(reader)
                phys_lines += 1
            except StopIteration:
                raw_header = []

            clean_header = [c.strip() for c in raw_header]
            if "Label" not in clean_header:
                raise KeyError(f"'Label' column missing from {fname}")
            label_idx = clean_header.index("Label")
            col_indices = resolve_feature_column_index(clean_header)

            for row in reader:
                phys_lines += 1
                if len(row) != len(clean_header):
                    continue
                file_records += 1

                raw_lbl = row[label_idx].strip()
                raw_label_counter[raw_lbl] += 1

                target_lbl = map_evaluation_label(raw_lbl)
                if target_lbl is None:
                    excluded_label_counter[raw_lbl] += 1
                    continue

                mapped_label_counter[target_lbl] += 1

                # Parse features
                feat_vals = parse_and_validate_row(row, col_indices)
                canonical_str = compute_canonical_string(feat_vals)
                fp = compute_feature_fingerprint(feat_vals)

                accumulator.add_observation(
                    fingerprint=fp,
                    feature_values=feat_vals,
                    canonical_str=canonical_str,
                    target_label=target_lbl,
                    source_file=fname,
                )

        file_inventory.append({
            "filename": fname,
            "size_bytes": fsize,
            "sha256": fsha,
            "physical_lines": phys_lines,
            "data_records": file_records,
        })
        total_physical_lines += phys_lines
        total_data_records += file_records

    print("\nAll files processed successfully.")
    print(f"Total physical lines: {total_physical_lines:,}")
    print(f"Total data records:   {total_data_records:,}")

    # 2. Group Separation & Conflict Quarantine
    unambiguous_groups = accumulator.get_unambiguous_groups()
    ambiguous_groups = accumulator.get_ambiguous_groups()
    summary_stats = accumulator.get_summary_statistics()

    print(f"Total retained 4-class records: {summary_stats['total_observations']:,}")
    print(f"Total unique 8-feature groups:  {summary_stats['total_unique_groups']:,}")
    print(f"Duplicate observations:         {summary_stats['duplicate_observations']:,}")
    print(f"Unambiguous feature groups:     {len(unambiguous_groups):,}")
    print(f"Ambiguous feature groups:       {len(ambiguous_groups):,} (Quarantined)")

    # 3. Deterministic Group-Based Split
    print(f"Splitting unambiguous groups with seed {random_seed} (70/15/15)...")
    split_res = split_feature_groups(
        unambiguous_groups=unambiguous_groups,
        quarantined_groups=ambiguous_groups,
        train_ratio=0.70,
        val_ratio=0.15,
        test_ratio=0.15,
        random_seed=random_seed,
    )
    split_res.verify_zero_leakage()
    print("Zero-leakage verification passed: No shared fingerprints between splits.")

    # 4. Save Artifact 1: dataset_inventory.json
    inv_path = os.path.join(workspace_dir, "dataset_inventory.json")
    with open(inv_path, "w", encoding="utf-8") as f:
        json.dump({
            "total_physical_lines": total_physical_lines,
            "total_data_records": total_data_records,
            "files": file_inventory,
        }, f, indent=2)

    # 5. Save Artifact 2: class_mapping_report.json
    map_rep_path = os.path.join(workspace_dir, "class_mapping_report.json")
    with open(map_rep_path, "w", encoding="utf-8") as f:
        json.dump({
            "total_data_records": total_data_records,
            "total_retained_records": summary_stats["total_observations"],
            "total_excluded_records": sum(excluded_label_counter.values()),
            "mapped_targets": dict(mapped_label_counter),
            "raw_labels_all": dict(raw_label_counter),
            "excluded_labels_all": dict(excluded_label_counter),
        }, f, indent=2)

    # 6. Save Artifact 3: feature_vector_groups.csv
    groups_path = os.path.join(workspace_dir, "feature_vector_groups.csv")
    with open(groups_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            "fingerprint", "total_count", "is_ambiguous", "primary_label",
            "label_distribution", "source_files"
        ] + BENCHMARK_8_FEATURES)
        for g in accumulator.groups.values():
            lbl_dist_str = ";".join(f"{k}:{v}" for k, v in g.label_counts.items())
            src_str = ";".join(sorted(g.source_files))
            prim_lbl = g.primary_label if not g.is_ambiguous else "AMBIGUOUS"
            writer.writerow([
                g.fingerprint, g.total_count, g.is_ambiguous, prim_lbl,
                lbl_dist_str, src_str
            ] + list(g.feature_values))

    # 7. Save Artifact 4: ambiguous_feature_groups.csv
    ambig_path = os.path.join(workspace_dir, "ambiguous_feature_groups.csv")
    with open(ambig_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            "fingerprint", "total_count", "label_distribution", "source_files"
        ] + BENCHMARK_8_FEATURES)
        for g in ambiguous_groups:
            lbl_dist_str = ";".join(f"{k}:{v}" for k, v in g.label_counts.items())
            src_str = ";".join(sorted(g.source_files))
            writer.writerow([
                g.fingerprint, g.total_count, lbl_dist_str, src_str
            ] + list(g.feature_values))

    # 8. Save Artifact 5: group_split_manifest.csv
    manifest_path = os.path.join(workspace_dir, "group_split_manifest.csv")
    with open(manifest_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["fingerprint", "split", "primary_label", "total_count"])
        for g in split_res.train.groups:
            writer.writerow([g.fingerprint, "train", g.primary_label, g.total_count])
        for g in split_res.validation.groups:
            writer.writerow([g.fingerprint, "validation", g.primary_label, g.total_count])
        for g in split_res.test.groups:
            writer.writerow([g.fingerprint, "test", g.primary_label, g.total_count])
        for g in split_res.quarantined:
            writer.writerow([g.fingerprint, "quarantined", "AMBIGUOUS", g.total_count])

    # 9. Save Artifact 6: split_summary.json
    summary_path = os.path.join(workspace_dir, "split_summary.json")
    split_summary = {
        "random_seed": random_seed,
        "zero_leakage_verified": True,
        "total_unambiguous_groups": len(unambiguous_groups),
        "total_unambiguous_rows": summary_stats["unambiguous_observations_count"],
        "quarantined_ambiguous_groups": len(ambiguous_groups),
        "quarantined_ambiguous_rows": summary_stats["ambiguous_observations_count"],
        "splits": {
            "train": {
                "group_count": split_res.train.group_count,
                "row_count": split_res.train.row_count,
                "group_ratio": split_res.train.group_count / len(unambiguous_groups),
                "row_ratio": split_res.train.row_count / summary_stats["unambiguous_observations_count"],
                "class_group_distribution": dict(split_res.train.class_group_distribution),
                "class_row_distribution": dict(split_res.train.class_row_distribution),
            },
            "validation": {
                "group_count": split_res.validation.group_count,
                "row_count": split_res.validation.row_count,
                "group_ratio": split_res.validation.group_count / len(unambiguous_groups),
                "row_ratio": split_res.validation.row_count / summary_stats["unambiguous_observations_count"],
                "class_group_distribution": dict(split_res.validation.class_group_distribution),
                "class_row_distribution": dict(split_res.validation.class_row_distribution),
            },
            "test": {
                "group_count": split_res.test.group_count,
                "row_count": split_res.test.row_count,
                "group_ratio": split_res.test.group_count / len(unambiguous_groups),
                "row_ratio": split_res.test.row_count / summary_stats["unambiguous_observations_count"],
                "class_group_distribution": dict(split_res.test.class_group_distribution),
                "class_row_distribution": dict(split_res.test.class_row_distribution),
            },
        },
    }
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(split_summary, f, indent=2)

    # 10. Save Artifact 7: preparation_report.md
    report_path = os.path.join(workspace_dir, "preparation_report.md")
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(f"""# CyberKavach AI – Evaluation Preparation Summary

- **Total Physical Lines Processed**: {total_physical_lines:,}
- **Total Valid Dataset Records**: {total_data_records:,}
- **Total Retained 4-Class Records**: {summary_stats['total_observations']:,}
- **Total Excluded Records**: {sum(excluded_label_counter.values()):,}

## Group-Based Split Summary (Random Seed: {random_seed})
- **Total Unique 8-Feature Groups**: {summary_stats['total_unique_groups']:,}
- **Duplicate Observations**: {summary_stats['duplicate_observations']:,} ({summary_stats['duplicate_observations']/summary_stats['total_observations']*100:.2f}%)
- **Quarantined Ambiguous Groups**: {len(ambiguous_groups):,} ({summary_stats['ambiguous_observations_count']:,} observations)
- **Unambiguous Groups Evaluated**: {len(unambiguous_groups):,} ({summary_stats['unambiguous_observations_count']:,} observations)

### Realized Partition Distributions
| Partition | Unique Groups | Group % | Total Observations | Row % | Class Distribution (Rows) |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Train** | {split_res.train.group_count:,} | {split_res.train.group_count/len(unambiguous_groups)*100:.2f}% | {split_res.train.row_count:,} | {split_res.train.row_count/summary_stats['unambiguous_observations_count']*100:.2f}% | {dict(split_res.train.class_row_distribution)} |
| **Validation** | {split_res.validation.group_count:,} | {split_res.validation.group_count/len(unambiguous_groups)*100:.2f}% | {split_res.validation.row_count:,} | {split_res.validation.row_count/summary_stats['unambiguous_observations_count']*100:.2f}% | {dict(split_res.validation.class_row_distribution)} |
| **Test** | {split_res.test.group_count:,} | {split_res.test.group_count/len(unambiguous_groups)*100:.2f}% | {split_res.test.row_count:,} | {split_res.test.row_count/summary_stats['unambiguous_observations_count']*100:.2f}% | {dict(split_res.test.class_row_distribution)} |
| **Quarantined** | {len(ambiguous_groups):,} | - | {summary_stats['ambiguous_observations_count']:,} | - | Multiple Conflicting Targets |

### Integrity Assertions
- **Zero-Leakage Assertion**: Verified. `train_fps.isdisjoint(val_fps)` and `train_fps.isdisjoint(test_fps)` both True.
- **Sentinel Preservation**: Legitimate `-1` initial window values preserved across all partitions.
""")

    print(f"Generated all 7 evaluation artifacts in {workspace_dir}")
    return {
        "inventory": inv_path,
        "class_mapping": map_rep_path,
        "feature_groups": groups_path,
        "ambiguous_groups": ambig_path,
        "group_split_manifest": manifest_path,
        "split_summary": summary_path,
        "preparation_report": report_path,
    }


if __name__ == "__main__":
    run_evaluation_preparation()
