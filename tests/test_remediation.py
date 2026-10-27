"""
tests/test_remediation.py
-------------------------
Comprehensive deterministic unit and integration tests for the
Optimal Multi-Vulnerability Remediation Planner (analysis/remediation.py).
"""

import unittest
from analysis.remediation import plan_optimal_remediation, _deduplicate_and_index_paths


class TestRemediationPlanner(unittest.TestCase):
    """Deterministic unit tests for Greedy Maximum Marginal Coverage planner."""

    def setUp(self):
        # Synthetic path fixtures
        self.path_p1 = {
            "path_assets": ["A001", "A003", "A004"],
            "path_hostnames": ["LOGIN", "APP", "EHR"],
            "path_probability": 0.85,
            "target_hostname": "EHR",
            "vulnerabilities": [
                {"vuln_id": "V1", "cve_id": "CVE-2021-44228", "cvss_score": 10.0, "asset_id": "A003"},
                {"vuln_id": "V2", "cve_id": "CVE-2022-22965", "cvss_score": 9.8, "asset_id": "A004"},
            ],
        }
        self.path_p2 = {
            "path_assets": ["A002", "A003", "A005"],
            "path_hostnames": ["PORTAL", "APP", "RADIOLOGY"],
            "path_probability": 0.75,
            "target_hostname": "RADIOLOGY",
            "vulnerabilities": [
                {"vuln_id": "V1", "cve_id": "CVE-2021-44228", "cvss_score": 10.0, "asset_id": "A003"},
                {"vuln_id": "V3", "cve_id": "CVE-2023-4863", "cvss_score": 8.8, "asset_id": "A002"},
            ],
        }
        self.path_p3 = {
            "path_assets": ["A007", "A008", "A006"],
            "path_hostnames": ["VPN", "FW", "PHARMACY"],
            "path_probability": 0.65,
            "target_hostname": "PHARMACY",
            "vulnerabilities": [
                {"vuln_id": "V4", "cve_id": "CVE-2023-27997", "cvss_score": 9.8, "asset_id": "A008"},
                {"vuln_id": "V5", "cve_id": "CVE-2021-34527", "cvss_score": 8.8, "asset_id": "A006"},
            ],
        }

    def test_single_candidate_blocks_all_paths(self):
        """1. A single choke-point candidate blocks 100% of paths."""
        paths = [self.path_p1, self.path_p2]
        # Both paths contain CVE-2021-44228 on A003
        result = plan_optimal_remediation(paths, budget=1)
        self.assertEqual(result["baseline_paths_count"], 2)
        self.assertEqual(result["blocked_paths_count"], 2)
        self.assertEqual(result["residual_paths_count"], 0)
        self.assertEqual(result["coverage_percentage"], 100.0)
        self.assertEqual(len(result["recommended_remediations"]), 1)
        self.assertEqual(result["recommended_remediations"][0]["cve_id"], "CVE-2021-44228")

    def test_overlapping_coverage(self):
        """2. Two candidates have overlapping coverage on paths."""
        paths = [self.path_p1, self.path_p2, self.path_p3]
        result = plan_optimal_remediation(paths, budget=2)
        # CVE-2021-44228 covers p1 & p2. Next, CVE-2023-27997 covers p3.
        self.assertEqual(result["baseline_paths_count"], 3)
        self.assertEqual(result["blocked_paths_count"], 3)
        self.assertEqual(result["residual_paths_count"], 0)
        self.assertEqual(result["coverage_percentage"], 100.0)

    def test_complementary_candidates_together(self):
        """3. Two complementary candidates together cover more paths than either individually."""
        path_a = {
            "path_assets": ["A001", "A004"],
            "vulnerabilities": [{"cve_id": "CVE-A", "cvss_score": 9.0, "asset_id": "A001"}],
        }
        path_b = {
            "path_assets": ["A002", "A005"],
            "vulnerabilities": [{"cve_id": "CVE-B", "cvss_score": 9.0, "asset_id": "A002"}],
        }
        res_k1 = plan_optimal_remediation([path_a, path_b], budget=1)
        self.assertEqual(res_k1["blocked_paths_count"], 1)

        res_k2 = plan_optimal_remediation([path_a, path_b], budget=2)
        self.assertEqual(res_k2["blocked_paths_count"], 2)
        self.assertEqual(res_k2["coverage_percentage"], 100.0)

    def test_budget_zero(self):
        """4. Budget K = 0 produces zero remediations without error."""
        paths = [self.path_p1, self.path_p2]
        result = plan_optimal_remediation(paths, budget=0)
        self.assertEqual(result["requested_budget"], 0)
        self.assertEqual(result["effective_budget"], 0)
        self.assertEqual(result["blocked_paths_count"], 0)
        self.assertEqual(result["residual_paths_count"], 2)
        self.assertEqual(result["coverage_percentage"], 0.0)
        self.assertEqual(len(result["recommended_remediations"]), 0)

    def test_negative_budget_rejected(self):
        """5. Negative budget K < 0 is rejected with ValueError."""
        with self.assertRaises(ValueError):
            plan_optimal_remediation([self.path_p1], budget=-1)

    def test_budget_exceeds_candidate_count(self):
        """6. Budget K exceeding candidate count is safely capped to available candidates."""
        # Only 2 distinct CVEs exist here: CVE-A and CVE-B
        path = {
            "path_assets": ["A001", "A002"],
            "vulnerabilities": [
                {"cve_id": "CVE-A", "cvss_score": 8.0, "asset_id": "A001"},
                {"cve_id": "CVE-B", "cvss_score": 7.0, "asset_id": "A002"},
            ],
        }
        result = plan_optimal_remediation([path], budget=100)
        self.assertEqual(result["requested_budget"], 100)
        # CVE-A is selected and immediately blocks the path. CVE-B has 0 marginal coverage.
        self.assertEqual(result["effective_budget"], 1)
        self.assertEqual(result["blocked_paths_count"], 1)

    def test_empty_paths_input(self):
        """7. Empty path list returns zeroed metrics without crashing."""
        result = plan_optimal_remediation([], budget=3)
        self.assertEqual(result["baseline_paths_count"], 0)
        self.assertEqual(result["blocked_paths_count"], 0)
        self.assertEqual(result["residual_paths_count"], 0)
        self.assertEqual(result["coverage_percentage"], 0.0)

    def test_paths_without_vulnerabilities(self):
        """8. Paths with no vulnerabilities are retained as unblockable residual paths."""
        path_clean = {"path_assets": ["A001", "A002"], "vulnerabilities": []}
        result = plan_optimal_remediation([path_clean], budget=3)
        self.assertEqual(result["baseline_paths_count"], 1)
        self.assertEqual(result["blocked_paths_count"], 0)
        self.assertEqual(result["residual_paths_count"], 1)
        self.assertEqual(result["coverage_percentage"], 0.0)

    def test_duplicate_cves_on_same_path(self):
        """9. Multiple occurrences of the same CVE on one path do not inflate counts."""
        path_dup = {
            "path_assets": ["A001", "A002"],
            "vulnerabilities": [
                {"cve_id": "CVE-DUP", "cvss_score": 9.0, "asset_id": "A001"},
                {"cve_id": "CVE-DUP", "cvss_score": 9.0, "asset_id": "A001"},
            ],
        }
        result = plan_optimal_remediation([path_dup], budget=1)
        self.assertEqual(result["baseline_paths_count"], 1)
        self.assertEqual(result["blocked_paths_count"], 1)
        self.assertEqual(result["residual_paths_count"], 0)

    def test_duplicate_path_records_deduplicated(self):
        """10. Repeated identical path records are deduplicated by asset sequence."""
        paths = [self.path_p1, self.path_p1]  # duplicate entry
        result = plan_optimal_remediation(paths, budget=1)
        self.assertEqual(result["baseline_paths_count"], 1)
        self.assertEqual(result["blocked_paths_count"], 1)

    def test_deterministic_tie_breaking(self):
        """11. Deterministic tie-breaking by alphabetical CVE ID when marginal coverage and CVSS match."""
        # CVE-B and CVE-A both cover 1 path with identical CVSS 9.0
        p1 = {
            "path_assets": ["A1", "A2"],
            "vulnerabilities": [{"cve_id": "CVE-B", "cvss_score": 9.0, "asset_id": "A1"}],
        }
        p2 = {
            "path_assets": ["A3", "A4"],
            "vulnerabilities": [{"cve_id": "CVE-A", "cvss_score": 9.0, "asset_id": "A3"}],
        }
        res = plan_optimal_remediation([p1, p2], budget=1)
        # Alphabetical tie-breaker chooses CVE-A over CVE-B
        self.assertEqual(res["recommended_remediations"][0]["cve_id"], "CVE-A")

    def test_multiple_vulnerabilities_on_one_path(self):
        """13. Chained multi-vulnerability path blocked by patching any intermediate vulnerability."""
        res = plan_optimal_remediation([self.path_p1], budget=1)
        self.assertEqual(res["blocked_paths_count"], 1)
        self.assertEqual(res["residual_paths_count"], 0)

    def test_residual_math_exactness(self):
        """14. Blocked paths + residual paths exactly equal baseline paths."""
        paths = [self.path_p1, self.path_p2, self.path_p3]
        for k in range(0, 5):
            res = plan_optimal_remediation(paths, budget=k)
            self.assertEqual(
                res["blocked_paths_count"] + res["residual_paths_count"],
                res["baseline_paths_count"],
                f"Invariant failed for K={k}",
            )

    def test_coverage_percentage_exactness(self):
        """15. Coverage percentage formula is mathematically exact."""
        paths = [self.path_p1, self.path_p2, self.path_p3]
        res = plan_optimal_remediation(paths, budget=1)
        expected_pct = round((res["blocked_paths_count"] / res["baseline_paths_count"]) * 100.0, 2)
        self.assertEqual(res["coverage_percentage"], expected_pct)

    def test_monotonicity_invariant(self):
        """16. Invariant: Increasing budget K never increases residual path count."""
        paths = [self.path_p1, self.path_p2, self.path_p3]
        prev_residual = len(paths)
        for k in range(0, 6):
            res = plan_optimal_remediation(paths, budget=k)
            self.assertLessEqual(
                res["residual_paths_count"],
                prev_residual,
                f"Monotonicity violated at K={k}",
            )
            prev_residual = res["residual_paths_count"]

    def test_greedy_uses_marginal_not_original_coverage(self):
        """17. Candidate selection uses marginal coverage of currently uncovered paths."""
        # p1 and p2 both share CVE-1.
        # p2 also has CVE-2.
        # p3 has CVE-2 and CVE-3.
        # Iteration 1: CVE-1 covers {p1, p2} (2 paths). Selected.
        # Iteration 2: CVE-2 originally covered {p2, p3} (2 paths), but p2 is already covered!
        #              Its marginal coverage is only {p3} (1 path).
        #              CVE-3 covers {p3} (1 path).
        # Both CVE-2 and CVE-3 tie on marginal coverage (1 path).
        p1 = {"path_assets": ["N1", "N2"], "vulnerabilities": [{"cve_id": "CVE-1", "cvss_score": 9.0}]}
        p2 = {"path_assets": ["N3", "N4"], "vulnerabilities": [{"cve_id": "CVE-1", "cvss_score": 9.0}, {"cve_id": "CVE-2", "cvss_score": 9.0}]}
        p3 = {"path_assets": ["N5", "N6"], "vulnerabilities": [{"cve_id": "CVE-2", "cvss_score": 9.0}, {"cve_id": "CVE-3", "cvss_score": 9.0}]}

        res = plan_optimal_remediation([p1, p2, p3], budget=2)
        self.assertEqual(res["recommended_remediations"][0]["cve_id"], "CVE-1")
        self.assertEqual(res["recommended_remediations"][0]["newly_blocked_paths_count"], 2)
        self.assertEqual(res["recommended_remediations"][1]["newly_blocked_paths_count"], 1)
        self.assertEqual(res["blocked_paths_count"], 3)

    def test_user_specified_overlapping_patch_fixture(self):
        """18. Synthetic fixture: Patch A blocks p1,p2; Patch B blocks p2,p3; Patch C blocks p4."""
        p1 = {"path_assets": ["A1", "A2"], "vulnerabilities": [{"cve_id": "CVE-A", "cvss_score": 9.0}]}
        p2 = {"path_assets": ["A2", "A3"], "vulnerabilities": [{"cve_id": "CVE-A", "cvss_score": 9.0}, {"cve_id": "CVE-B", "cvss_score": 9.0}]}
        p3 = {"path_assets": ["A3", "A4"], "vulnerabilities": [{"cve_id": "CVE-B", "cvss_score": 9.0}]}
        p4 = {"path_assets": ["A4", "A5"], "vulnerabilities": [{"cve_id": "CVE-C", "cvss_score": 9.0}]}
        paths = [p1, p2, p3, p4]

        # K=1: CVE-A blocks {p1, p2} (2 paths)
        res_k1 = plan_optimal_remediation(paths, budget=1)
        self.assertEqual(res_k1["recommended_remediations"][0]["cve_id"], "CVE-A")
        self.assertEqual(res_k1["blocked_paths_count"], 2)

        # K=2: CVE-A blocks {p1, p2}, then CVE-B blocks {p3} (3 paths total)
        res_k2 = plan_optimal_remediation(paths, budget=2)
        selected_k2 = [r["cve_id"] for r in res_k2["recommended_remediations"]]
        self.assertEqual(selected_k2, ["CVE-A", "CVE-B"])
        self.assertEqual(res_k2["blocked_paths_count"], 3)

        # K=3: CVE-C is added, covering all 4 paths (100%)
        res_k3 = plan_optimal_remediation(paths, budget=3)
        self.assertEqual(res_k3["blocked_paths_count"], 4)
        self.assertEqual(res_k3["coverage_percentage"], 100.0)

    def test_greedy_vs_global_optimum_suboptimality(self):
        """19. Verified example where greedy maximum coverage yields 7/8 paths vs exact optimum 8/8."""
        cve_map = {
            "p1": ["CVE-1", "CVE-2"],
            "p2": ["CVE-1", "CVE-2"],
            "p3": ["CVE-1", "CVE-3"],
            "p4": ["CVE-1", "CVE-3"],
            "p5": ["CVE-1", "CVE-3"],
            "p6": ["CVE-2"],
            "p7": ["CVE-2"],
            "p8": ["CVE-3"],
        }
        paths = [
            {"path_assets": [f"Node_{pid}"], "vulnerabilities": [{"cve_id": c, "cvss_score": 9.0} for c in cves]}
            for pid, cves in cve_map.items()
        ]
        res = plan_optimal_remediation(paths, budget=2)
        # Greedy picks CVE-1 (5 paths), then CVE-2 (2 marginal paths) -> 7 total
        # Exact combinatorial optimum {CVE-2, CVE-3} covers all 8 paths
        self.assertEqual(res["blocked_paths_count"], 7)
        self.assertEqual(res["baseline_paths_count"], 8)
        self.assertLess(res["blocked_paths_count"], 8)

    def test_get_optimal_remediation_plan_bounds_validation(self):
        """20. Internal interface boundary checks reject out-of-range budget and max_hops."""
        from analysis.remediation import get_optimal_remediation_plan

        with self.assertRaises(ValueError):
            get_optimal_remediation_plan(budget=-1)
        with self.assertRaises(ValueError):
            get_optimal_remediation_plan(budget=51)
        with self.assertRaises(ValueError):
            get_optimal_remediation_plan(max_hops=0)
        with self.assertRaises(ValueError):
            get_optimal_remediation_plan(max_hops=16)


if __name__ == "__main__":
    unittest.main()
