"""
Feature vector grouping and conflicting-label quarantine module (Phase 5.2).

Aggregates observations sharing identical 8-feature fingerprints.
Identifies feature-vector groups associated with conflicting target labels
and quarantines them from the primary evaluation split.
"""

from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple


@dataclass
class FeatureGroup:
    """Represents a unique 8-feature vector and its aggregate observation statistics."""
    fingerprint: str
    feature_values: Tuple[float, ...]
    canonical_string: str
    total_count: int = 0
    label_counts: Counter = field(default_factory=Counter)
    source_files: Set[str] = field(default_factory=set)

    @property
    def is_ambiguous(self) -> bool:
        """True if the group has observations with conflicting target labels."""
        return len(self.label_counts) > 1

    @property
    def primary_label(self) -> str:
        """The unanimous target class if unambiguous; raises ValueError if ambiguous."""
        if self.is_ambiguous:
            raise ValueError(
                f"Group {self.fingerprint} has conflicting labels: {dict(self.label_counts)}"
            )
        if not self.label_counts:
            raise ValueError(f"Group {self.fingerprint} has no labels recorded.")
        return next(iter(self.label_counts.keys()))


class FeatureGroupAccumulator:
    """Accumulates observations into feature-vector groups and categorizes ambiguity."""

    def __init__(self) -> None:
        self.groups: Dict[str, FeatureGroup] = {}
        self.total_processed: int = 0
        self.total_excluded: int = 0

    def add_observation(
        self,
        fingerprint: str,
        feature_values: Tuple[float, ...],
        canonical_str: str,
        target_label: str,
        source_file: str,
    ) -> None:
        """Record a single valid 4-class evaluation observation."""
        if fingerprint not in self.groups:
            self.groups[fingerprint] = FeatureGroup(
                fingerprint=fingerprint,
                feature_values=feature_values,
                canonical_string=canonical_str,
            )

        group = self.groups[fingerprint]
        group.total_count += 1
        group.label_counts[target_label] += 1
        group.source_files.add(source_file)
        self.total_processed += 1

    def get_unambiguous_groups(self) -> List[FeatureGroup]:
        """Return all feature groups associated with exactly one target class."""
        return [g for g in self.groups.values() if not g.is_ambiguous]

    def get_ambiguous_groups(self) -> List[FeatureGroup]:
        """Return all feature groups associated with conflicting target classes."""
        return [g for g in self.groups.values() if g.is_ambiguous]

    def get_summary_statistics(self) -> Dict[str, int]:
        """Compute aggregate counts of unique groups, duplicates, and ambiguity."""
        total_unique = len(self.groups)
        total_observations = sum(g.total_count for g in self.groups.values())
        duplicate_observations = total_observations - total_unique

        ambiguous_groups = self.get_ambiguous_groups()
        ambiguous_observations = sum(g.total_count for g in ambiguous_groups)

        unambiguous_groups = self.get_unambiguous_groups()
        unambiguous_observations = sum(g.total_count for g in unambiguous_groups)

        return {
            "total_observations": total_observations,
            "total_unique_groups": total_unique,
            "duplicate_observations": duplicate_observations,
            "unambiguous_groups_count": len(unambiguous_groups),
            "unambiguous_observations_count": unambiguous_observations,
            "ambiguous_groups_count": len(ambiguous_groups),
            "ambiguous_observations_count": ambiguous_observations,
        }
