"""
analysis/remediation.py
-----------------------
Optimal Multi-Vulnerability Remediation Planner — Budget-Constrained Defense Engine.

Problem Statement:
Given a set of discovered attack paths to critical hospital assets and a limited
remediation budget K (maximum number of CVE patches that can be deployed),
select the subset S of vulnerabilities (|S| <= K) that blocks the maximum number
of distinct attack paths.

Algorithm:
Greedy Maximum Marginal Coverage with deterministic multi-level tie-breaking.
Theoretical Guarantee: (1 - 1/e) ≈ 63.2% of optimal coverage (Nemhauser et al., 1978).
"""

import logging
from typing import List, Dict, Any, Optional, Set, Tuple

logger = logging.getLogger(__name__)


def _deduplicate_and_index_paths(
    paths: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], Dict[str, Set[str]], Dict[str, Dict[str, Any]]]:
    """
    Normalizes and deduplicates attack paths by their asset sequence.
    Builds:
      1. unique_paths: list of deduplicated path dictionaries.
      2. cve_to_paths: mapping from cve_id -> set of path_keys it appears on.
      3. cve_metadata: mapping from cve_id -> details (cvss, epss, in_kev, assets).
    """
    unique_paths: List[Dict[str, Any]] = []
    seen_path_keys: Set[str] = set()
    cve_to_paths: Dict[str, Set[str]] = {}
    cve_metadata: Dict[str, Dict[str, Any]] = {}

    for path in paths:
        path_assets = path.get("path_assets", [])
        if not path_assets:
            continue
        path_key = "->".join(path_assets)
        if path_key in seen_path_keys:
            continue
        seen_path_keys.add(path_key)

        # Store deduplicated path with consistent path_key
        path_copy = dict(path)
        path_copy["path_key"] = path_key
        unique_paths.append(path_copy)

        # Extract vulnerabilities on this path
        vulns_on_path = path.get("vulnerabilities", [])
        seen_cves_on_this_path = set()

        for v in vulns_on_path:
            cve_id = v.get("cve_id")
            if not cve_id or not isinstance(cve_id, str):
                continue
            cve_id = cve_id.strip()
            if not cve_id:
                continue

            # Record path coverage for this CVE
            cve_to_paths.setdefault(cve_id, set()).add(path_key)

            # Accumulate metadata (highest CVSS, EPSS, assets)
            if cve_id not in cve_metadata:
                cve_metadata[cve_id] = {
                    "cve_id": cve_id,
                    "cvss_score": float(v.get("cvss_score") or 0.0),
                    "epss_score": v.get("epss_score"),
                    "in_kev": bool(v.get("in_kev", False)),
                    "p_exploit": v.get("p_exploit"),
                    "affected_assets": set(),
                }
            if v.get("asset_id"):
                cve_metadata[cve_id]["affected_assets"].add(v["asset_id"])
            if v.get("cvss_score"):
                current_cvss = float(v.get("cvss_score") or 0.0)
                if current_cvss > cve_metadata[cve_id]["cvss_score"]:
                    cve_metadata[cve_id]["cvss_score"] = current_cvss

    return unique_paths, cve_to_paths, cve_metadata


def plan_optimal_remediation(
    paths: List[Dict[str, Any]],
    budget: int = 3,
) -> Dict[str, Any]:
    """
    Computes an optimal patch plan using Greedy Maximum Marginal Coverage.

    Args:
        paths: List of attack path dicts (e.g. from get_hospital_attack_paths).
        budget: Maximum number of CVE patches (budget K >= 0).

    Returns:
        Structured plan detailing selected CVEs, before/after path counts,
        percentage coverage, and residual unblocked paths.

    Raises:
        ValueError: If budget is negative.
    """
    if budget < 0:
        raise ValueError(f"Remediation budget K must be a non-negative integer. Got: {budget}")

    unique_paths, cve_to_paths, cve_metadata = _deduplicate_and_index_paths(paths)
    total_baseline_paths = len(unique_paths)

    # Base case: no attack paths exist
    if total_baseline_paths == 0:
        return {
            "requested_budget": budget,
            "effective_budget": 0,
            "baseline_paths_count": 0,
            "blocked_paths_count": 0,
            "residual_paths_count": 0,
            "coverage_percentage": 0.0,
            "recommended_remediations": [],
            "residual_paths": [],
            "algorithm_metadata": {
                "method": "Greedy Maximum Coverage",
                "approximation_ratio": "1 - 1/e (~63.2%)",
                "status": "No active attack paths found to remediate.",
                "is_simulation": True,
            },
        }

    # Base case: budget is zero
    if budget == 0:
        return {
            "requested_budget": 0,
            "effective_budget": 0,
            "baseline_paths_count": total_baseline_paths,
            "blocked_paths_count": 0,
            "residual_paths_count": total_baseline_paths,
            "coverage_percentage": 0.0,
            "recommended_remediations": [],
            "residual_paths": [
                {
                    "path_assets": p.get("path_assets", []),
                    "path_hostnames": p.get("path_hostnames", []),
                    "path_probability": p.get("path_probability", 0.0),
                    "target_hostname": p.get("target_hostname", ""),
                }
                for p in unique_paths
            ],
            "algorithm_metadata": {
                "method": "Greedy Maximum Coverage",
                "approximation_ratio": "1 - 1/e (~63.2%)",
                "status": "Budget is 0. No remediations applied.",
                "is_simulation": True,
            },
        }

    # Greedy Selection Loop
    uncovered_path_keys: Set[str] = {p["path_key"] for p in unique_paths}
    selected_cves: List[str] = []
    recommended_remediations: List[Dict[str, Any]] = []
    remaining_candidates: Set[str] = set(cve_to_paths.keys())

    step_rank = 1
    while len(selected_cves) < budget and remaining_candidates and uncovered_path_keys:
        # Evaluate marginal coverage for all available candidates
        candidate_scores: List[Tuple[int, int, float, str]] = []

        for cve in remaining_candidates:
            cve_paths = cve_to_paths[cve]
            marginal_covered = len(cve_paths & uncovered_path_keys)
            total_baseline_covered = len(cve_paths)
            cvss = cve_metadata[cve]["cvss_score"]
            # Sorting tuple: (marginal_covered DESC, total_baseline_covered DESC, cvss DESC, cve_id ASC)
            # Invert cve_id string comparison by using standard tie-breaking
            candidate_scores.append((marginal_covered, total_baseline_covered, cvss, cve))

        # Filter out candidates that offer 0 marginal coverage
        candidate_scores = [c for c in candidate_scores if c[0] > 0]
        if not candidate_scores:
            break

        # Sort candidate scores deterministically:
        # Highest marginal coverage, then highest baseline coverage, then highest CVSS, then alphabetical CVE ID
        candidate_scores.sort(
            key=lambda x: (x[0], x[1], x[2]),
            reverse=True,
        )

        # For exact ties on (marginal, baseline, cvss), sort alphabetically by cve_id ASC
        best_tuple = candidate_scores[0]
        tied_candidates = [
            c for c in candidate_scores
            if c[0] == best_tuple[0] and c[1] == best_tuple[1] and c[2] == best_tuple[2]
        ]
        tied_candidates.sort(key=lambda x: x[3])  # Alphabetical by cve_id
        best_cve = tied_candidates[0][3]
        newly_covered_keys = cve_to_paths[best_cve] & uncovered_path_keys
        marginal_count = len(newly_covered_keys)

        # Update state
        selected_cves.append(best_cve)
        remaining_candidates.remove(best_cve)
        uncovered_path_keys -= newly_covered_keys

        meta = cve_metadata[best_cve]
        cumulative_blocked = total_baseline_paths - len(uncovered_path_keys)
        cumulative_pct = round((cumulative_blocked / total_baseline_paths) * 100.0, 2)

        recommended_remediations.append({
            "rank": step_rank,
            "cve_id": best_cve,
            "newly_blocked_paths_count": marginal_count,
            "cumulative_blocked_paths_count": cumulative_blocked,
            "cumulative_coverage_percentage": cumulative_pct,
            "cvss_score": meta["cvss_score"],
            "epss_score": meta.get("epss_score"),
            "in_kev": meta.get("in_kev", False),
            "affected_assets": sorted(list(meta["affected_assets"])),
            "reason": (
                f"Patching {best_cve} blocks {marginal_count} additional distinct attack path(s) "
                f"across affected asset(s): {', '.join(sorted(list(meta['affected_assets'])))}."
            ),
        })
        step_rank += 1

    blocked_count = total_baseline_paths - len(uncovered_path_keys)
    residual_count = len(uncovered_path_keys)
    coverage_pct = round((blocked_count / total_baseline_paths) * 100.0, 2) if total_baseline_paths > 0 else 0.0

    # Build residual paths list
    residual_paths = [
        {
            "path_assets": p.get("path_assets", []),
            "path_hostnames": p.get("path_hostnames", []),
            "path_probability": p.get("path_probability", 0.0),
            "target_hostname": p.get("target_hostname", ""),
        }
        for p in unique_paths
        if p["path_key"] in uncovered_path_keys
    ]

    return {
        "requested_budget": budget,
        "effective_budget": len(selected_cves),
        "baseline_paths_count": total_baseline_paths,
        "blocked_paths_count": blocked_count,
        "residual_paths_count": residual_count,
        "coverage_percentage": coverage_pct,
        "recommended_remediations": recommended_remediations,
        "residual_paths": residual_paths,
        "algorithm_metadata": {
            "method": "Greedy Maximum Coverage",
            "approximation_ratio": "1 - 1/e (~63.2%) minimum theoretical bound",
            "tie_breaking": "Marginal Coverage -> Total Baseline Paths -> CVSS -> Alphabetical CVE ID",
            "is_simulation": True,
            "note": (
                "Simulation based on analyzed attack paths to hospital assets. "
                "Remediation neutralizes traversed paths without altering the live database."
            ),
        },
    }


def get_optimal_remediation_plan(
    budget: int = 3,
    max_hops: int = 6,
    allow_offline_fallback: bool = False,
) -> Dict[str, Any]:
    """
    Live integration: pulls attack paths from hospital analysis and returns the optimal plan.

    Args:
        budget: Number of patches to plan (0 to 50).
        max_hops: Attack path search depth (1 to 15).
        allow_offline_fallback: If True, returns empty plan on DB failure; otherwise raises.
    """
    if not isinstance(budget, int) or budget < 0 or budget > 50:
        raise ValueError(f"Remediation budget K must be an integer between 0 and 50. Got: {budget}")
    if not isinstance(max_hops, int) or max_hops < 1 or max_hops > 15:
        raise ValueError(f"Search depth max_hops must be an integer between 1 and 15. Got: {max_hops}")

    from analysis.hospital import get_hospital_attack_paths

    try:
        paths = get_hospital_attack_paths(max_hops=max_hops)
    except Exception as e:
        if allow_offline_fallback:
            logger.warning("Failed to retrieve live hospital attack paths (fallback active): %s", e)
            paths = []
        else:
            logger.error("Failed to retrieve live hospital attack paths: %s", e)
            raise

    return plan_optimal_remediation(paths=paths, budget=budget)
