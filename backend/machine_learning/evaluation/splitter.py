"""
Reproducible group-based dataset splitter for CyberKavach AI (Phase 5.2).

Partitions unambiguous feature groups into Train (70%), Validation (15%),
and Test (15%) with:
- Fixed random seed: 42.
- Stratification by target class at feature-group level.
- Zero leakage: No identical feature fingerprint crosses splits.
"""

import math
import random
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Dict, List, Set
from .grouping import FeatureGroup


@dataclass
class SplitPartition:
    """Contains feature groups assigned to a specific partition."""
    name: str
    groups: List[FeatureGroup]

    @property
    def group_count(self) -> int:
        return len(self.groups)

    @property
    def row_count(self) -> int:
        return sum(g.total_count for g in self.groups)

    @property
    def class_group_distribution(self) -> Counter:
        return Counter(g.primary_label for g in self.groups)

    @property
    def class_row_distribution(self) -> Counter:
        counts: Counter = Counter()
        for g in self.groups:
            counts[g.primary_label] += g.total_count
        return counts

    @property
    def fingerprints(self) -> Set[str]:
        return {g.fingerprint for g in self.groups}


@dataclass
class SplitResult:
    """Complete results of the reproducible group-based split."""
    train: SplitPartition
    validation: SplitPartition
    test: SplitPartition
    quarantined: List[FeatureGroup]

    def verify_zero_leakage(self) -> bool:
        """Verify that train, validation, and test partitions are strictly disjoint."""
        train_fps = self.train.fingerprints
        val_fps = self.validation.fingerprints
        test_fps = self.test.fingerprints

        assert train_fps.isdisjoint(val_fps), "Leakage detected: train & val share fingerprints."
        assert train_fps.isdisjoint(test_fps), "Leakage detected: train & test share fingerprints."
        assert val_fps.isdisjoint(test_fps), "Leakage detected: val & test share fingerprints."
        return True


def split_feature_groups(
    unambiguous_groups: List[FeatureGroup],
    quarantined_groups: List[FeatureGroup],
    train_ratio: float = 0.70,
    val_ratio: float = 0.15,
    test_ratio: float = 0.15,
    random_seed: int = 42,
) -> SplitResult:
    """
    Perform a deterministic, group-stratified split on unambiguous feature groups.
    All occurrences of identical feature vectors remain strictly in the same partition.
    """
    if not math.isclose(train_ratio + val_ratio + test_ratio, 1.0, rel_tol=1e-5):
        raise ValueError("Split ratios must sum to 1.0.")

    # Group unambiguous feature groups by target class
    by_class: Dict[str, List[FeatureGroup]] = defaultdict(list)
    for g in unambiguous_groups:
        by_class[g.primary_label].append(g)

    train_groups: List[FeatureGroup] = []
    val_groups: List[FeatureGroup] = []
    test_groups: List[FeatureGroup] = []

    rng = random.Random(random_seed)

    for target_class, class_groups in sorted(by_class.items()):
        # Deterministically sort by fingerprint before shuffling to eliminate iteration variance
        sorted_groups = sorted(class_groups, key=lambda g: g.fingerprint)
        rng.shuffle(sorted_groups)

        n_groups = len(sorted_groups)
        n_train = int(round(n_groups * train_ratio))
        n_val = int(round(n_groups * val_ratio))
        # Ensure that small classes have at least 1 group in val/test if n_groups >= 3
        if n_groups >= 3:
            if n_val == 0:
                n_val = 1
                n_train -= 1
            if (n_groups - n_train - n_val) == 0:
                n_train -= 1

        n_test = n_groups - n_train - n_val

        train_groups.extend(sorted_groups[:n_train])
        val_groups.extend(sorted_groups[n_train : n_train + n_val])
        test_groups.extend(sorted_groups[n_train + n_val :])

    train_partition = SplitPartition("train", train_groups)
    val_partition = SplitPartition("validation", val_groups)
    test_partition = SplitPartition("test", test_groups)

    result = SplitResult(
        train=train_partition,
        validation=val_partition,
        test=test_partition,
        quarantined=quarantined_groups,
    )

    result.verify_zero_leakage()
    return result
