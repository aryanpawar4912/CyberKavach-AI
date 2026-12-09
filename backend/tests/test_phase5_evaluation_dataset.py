"""
Unit tests for CyberKavach AI Phase 5.2 reproducible evaluation dataset preparation.

Tests:
1. Label mapping & Unicode Web Attack Brute Force normalization.
2. Exclusion of unsupported attack categories.
3. Feature ordering and contract validation.
4. Numeric canonicalization and stable SHA-256 fingerprinting.
5. Preservation of the -1 initial window sentinel.
6. Feature-vector grouping and duplicate accumulation.
7. Ambiguous/conflicting label group detection.
8. Deterministic group-based 70/15/15 splitting with seed 42.
9. Zero feature-fingerprint leakage assertion across partitions.
"""

import unittest
from backend.machine_learning.evaluation.label_mapping import (
    map_evaluation_label,
    is_excluded_label,
    normalize_raw_label,
)
from backend.machine_learning.evaluation.feature_contract import (
    BENCHMARK_8_FEATURES,
    resolve_feature_column_index,
    parse_canonical_feature,
    parse_and_validate_row,
)
from backend.machine_learning.evaluation.fingerprinting import (
    compute_feature_fingerprint,
    compute_canonical_string,
    canonicalize_feature_token,
)
from backend.machine_learning.evaluation.grouping import (
    FeatureGroup,
    FeatureGroupAccumulator,
)
from backend.machine_learning.evaluation.splitter import (
    split_feature_groups,
)


class TestEvaluationLabelMapping(unittest.TestCase):
    """Test 4-class evaluation mapping and Unicode normalization."""

    def test_benign_mapping(self):
        self.assertEqual(map_evaluation_label("BENIGN"), "BENIGN")
        self.assertEqual(map_evaluation_label("  BENIGN  "), "BENIGN")

    def test_bruteforce_patator_mapping(self):
        self.assertEqual(map_evaluation_label("FTP-Patator"), "BruteForce")
        self.assertEqual(map_evaluation_label("SSH-Patator"), "BruteForce")

    def test_web_attack_brute_force_unicode_normalization(self):
        # Raw byte sequence \xef\xbf\xbd decoded as UTF-8 replacement char U+FFFD
        raw_unicode = "Web Attack \ufffd Brute Force"
        self.assertEqual(map_evaluation_label(raw_unicode), "BruteForce")
        self.assertEqual(map_evaluation_label("Web Attack  Brute Force"), "BruteForce")
        self.assertEqual(map_evaluation_label("Web Attack Brute Force"), "BruteForce")

    def test_ddos_and_portscan_mapping(self):
        self.assertEqual(map_evaluation_label("DDoS"), "DDoS")
        self.assertEqual(map_evaluation_label("PortScan"), "PortScan")

    def test_excluded_labels(self):
        excluded = [
            "Bot",
            "DoS Hulk",
            "DoS GoldenEye",
            "DoS slowloris",
            "DoS Slowhttptest",
            "Heartbleed",
            "Infiltration",
            "Web Attack \ufffd XSS",
            "Web Attack  Sql Injection",
            "UnknownThreat",
            "",
            None,
        ]
        for lbl in excluded:
            self.assertIsNone(map_evaluation_label(lbl))
            self.assertTrue(is_excluded_label(lbl))


class TestFeatureContractAndParsing(unittest.TestCase):
    """Test feature validation, ordering, and sentinel preservation."""

    def test_feature_ordering_matches_benchmark(self):
        expected = [
            "Destination Port",
            "Flow Duration",
            "Total Fwd Packets",
            "Total Backward Packets",
            "Total Length of Fwd Packets",
            "Flow IAT Mean",
            "Init Win Bytes Fwd",
            "SYN Flag Count",
        ]
        self.assertEqual(BENCHMARK_8_FEATURES, expected)

    def test_header_resolution(self):
        header = [
            " Destination Port", " Flow Duration", " Total Fwd Packets",
            " Total Backward Packets", "Total Length of Fwd Packets",
            " Flow IAT Mean", "Init_Win_bytes_forward", " SYN Flag Count", " Label"
        ]
        idx_map = resolve_feature_column_index(header)
        self.assertEqual(len(idx_map), 8)
        self.assertEqual(idx_map["Destination Port"], 0)
        self.assertEqual(idx_map["Init Win Bytes Fwd"], 6)

    def test_sentinel_neg1_preserved(self):
        val = parse_canonical_feature("Init Win Bytes Fwd", "-1")
        self.assertEqual(val, -1.0)
        val_int = parse_canonical_feature("Init Win Bytes Fwd", -1)
        self.assertEqual(val_int, -1.0)

    def test_reject_nan_inf_invalid(self):
        with self.assertRaises(ValueError):
            parse_canonical_feature("Flow Duration", "nan")
        with self.assertRaises(ValueError):
            parse_canonical_feature("Flow Duration", "inf")
        with self.assertRaises(ValueError):
            parse_canonical_feature("Destination Port", "invalid_number")
        with self.assertRaises(ValueError):
            parse_canonical_feature("Destination Port", "70000")  # port > 65535


class TestFingerprintingAndCanonicalization(unittest.TestCase):
    """Test numeric canonicalization and deterministic fingerprinting."""

    def test_equivalent_numeric_representations_match(self):
        # 80 vs 80.0 vs 80.000 for integer feature
        tok1 = canonicalize_feature_token("Destination Port", 80)
        tok2 = canonicalize_feature_token("Destination Port", 80.0)
        self.assertEqual(tok1, tok2)
        self.assertEqual(tok1, "80")

        # 1.0 vs 1.000 for float feature
        tok_f1 = canonicalize_feature_token("Flow Duration", 1.0)
        tok_f2 = canonicalize_feature_token("Flow Duration", 1.000)
        self.assertEqual(tok_f1, tok_f2)

    def test_fingerprint_stability(self):
        vec1 = (80.0, 1000.0, 2.0, 2.0, 120.0, 500.0, -1.0, 1.0)
        vec2 = (80, 1000.000, 2, 2.0, 120, 500.0, -1, 1)
        fp1 = compute_feature_fingerprint(vec1)
        fp2 = compute_feature_fingerprint(vec2)
        self.assertEqual(fp1, fp2)
        self.assertEqual(len(fp1), 64)

    def test_distinct_values_produce_distinct_fingerprints(self):
        vec_neg1 = (80.0, 1000.0, 2.0, 2.0, 120.0, 500.0, -1.0, 1.0)
        vec_zero = (80.0, 1000.0, 2.0, 2.0, 120.0, 500.0, 0.0, 1.0)
        fp_neg1 = compute_feature_fingerprint(vec_neg1)
        fp_zero = compute_feature_fingerprint(vec_zero)
        self.assertNotEqual(fp_neg1, fp_zero)


class TestGroupingAndSplitting(unittest.TestCase):
    """Test feature grouping, conflict quarantine, and leak-free splitting."""

    def test_accumulator_and_conflict_quarantine(self):
        acc = FeatureGroupAccumulator()
        fp1 = "hash_aaa"
        fp2 = "hash_bbb"
        vec1 = (80.0, 1000.0, 2.0, 2.0, 120.0, 500.0, 29200.0, 1.0)
        vec2 = (443.0, 2000.0, 5.0, 4.0, 250.0, 400.0, 8192.0, 0.0)

        # Unambiguous observations
        acc.add_observation(fp1, vec1, "canon1", "BENIGN", "file1.csv")
        acc.add_observation(fp1, vec1, "canon1", "BENIGN", "file2.csv")

        # Ambiguous observations (same feature fingerprint with conflicting labels)
        acc.add_observation(fp2, vec2, "canon2", "BENIGN", "file1.csv")
        acc.add_observation(fp2, vec2, "canon2", "PortScan", "file2.csv")

        unambig = acc.get_unambiguous_groups()
        ambig = acc.get_ambiguous_groups()

        self.assertEqual(len(unambig), 1)
        self.assertEqual(unambig[0].fingerprint, fp1)
        self.assertEqual(unambig[0].total_count, 2)
        self.assertEqual(unambig[0].primary_label, "BENIGN")

        self.assertEqual(len(ambig), 1)
        self.assertEqual(ambig[0].fingerprint, fp2)
        self.assertEqual(ambig[0].total_count, 2)
        self.assertTrue(ambig[0].is_ambiguous)

    def test_deterministic_split_and_zero_leakage(self):
        groups = []
        classes = ["BENIGN", "BruteForce", "DDoS", "PortScan"]

        # Create 100 synthetic groups (25 per class)
        for i in range(100):
            cls = classes[i % 4]
            fp = f"fingerprint_{i:04d}"
            vec = (float(i), 100.0, 1.0, 1.0, 50.0, 10.0, -1.0, 0.0)
            g = FeatureGroup(
                fingerprint=fp,
                feature_values=vec,
                canonical_string=f"canon_{i}",
                total_count=3,  # each group has 3 observations
            )
            g.label_counts[cls] = 3
            groups.append(g)

        split_res = split_feature_groups(
            unambiguous_groups=groups,
            quarantined_groups=[],
            train_ratio=0.70,
            val_ratio=0.15,
            test_ratio=0.15,
            random_seed=42,
        )

        # Verify zero leakage assertion
        self.assertTrue(split_res.verify_zero_leakage())

        # Total groups = 100, observations = 300
        self.assertEqual(split_res.train.group_count, 72)  # stratified rounding
        self.assertEqual(split_res.validation.group_count, 16)
        self.assertEqual(split_res.test.group_count, 12)
        self.assertEqual(split_res.train.row_count + split_res.validation.row_count + split_res.test.row_count, 300)

        # Verify all 4 classes present in every split
        for part in [split_res.train, split_res.validation, split_res.test]:
            for cls in classes:
                self.assertGreater(part.class_group_distribution[cls], 0)

        # Determinism check with seed 42
        split_res2 = split_feature_groups(
            unambiguous_groups=groups,
            quarantined_groups=[],
            train_ratio=0.70,
            val_ratio=0.15,
            test_ratio=0.15,
            random_seed=42,
        )
        self.assertEqual(split_res.train.fingerprints, split_res2.train.fingerprints)


if __name__ == "__main__":
    unittest.main()
