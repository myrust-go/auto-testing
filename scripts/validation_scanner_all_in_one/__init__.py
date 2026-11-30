"""All-in-one six-responsibility RustFS Data Scanner validation suite."""

from .oracles import (
    ALL_IN_ONE_CASES,
    SCANNER_WORK_SOURCES,
    OracleCheckResult,
    correlate_scanner_deep_heal_journal,
    evaluate_case_oracles,
    normalize_scanner_source_counters,
    verify_inv1_heal_before_propagate,
    verify_inv2_no_resurrection,
    verify_inv3_worm_supremacy,
    verify_inv4_ilm_replication_convergence,
    verify_inv5_certified_usage_ground_truth,
    verify_inv6_all_sources_anti_starvation,
    verify_inv7_unrecoverable_bitrot_containment,
    verify_inv8_cleanup_and_zero_orphan_residue,
)
from .topology import (
    DEFAULT_ALL_IN_ONE_ENV,
    DEFAULT_NODES,
    FleetLease,
    TopologySpec,
    build_topology,
    validate_topology_spec,
)

__all__ = [
    "ALL_IN_ONE_CASES",
    "DEFAULT_ALL_IN_ONE_ENV",
    "DEFAULT_NODES",
    "FleetLease",
    "OracleCheckResult",
    "SCANNER_WORK_SOURCES",
    "TopologySpec",
    "build_topology",
    "correlate_scanner_deep_heal_journal",
    "evaluate_case_oracles",
    "normalize_scanner_source_counters",
    "validate_topology_spec",
    "verify_inv1_heal_before_propagate",
    "verify_inv2_no_resurrection",
    "verify_inv3_worm_supremacy",
    "verify_inv4_ilm_replication_convergence",
    "verify_inv5_certified_usage_ground_truth",
    "verify_inv6_all_sources_anti_starvation",
    "verify_inv7_unrecoverable_bitrot_containment",
    "verify_inv8_cleanup_and_zero_orphan_residue",
]
