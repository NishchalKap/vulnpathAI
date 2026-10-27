"""
tests/test_api.py
------------------
Offline contract and request-validation tests (with mocked graph layer),
plus live Neo4j integration tests for /hospital endpoints.
"""

import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from api.main import app


def _is_neo4j_live() -> bool:
    """Checks whether Neo4j is online and responsive for live API tests."""
    try:
        from graph.connection import get_connection
        conn = get_connection()
        conn.run_query("RETURN 1 AS ping")
        return True
    except Exception:
        return False


# Sample deterministic attack path fixture for offline mocked API tests
MOCK_ATTACK_PATHS = [
    {
        "path_assets": ["A001", "A003", "A004"],
        "path_hostnames": ["LOGIN", "APP", "EHR"],
        "path_probability": 0.85,
        "path_weight": 0.1625,
        "target_hostname": "EHR",
        "vulnerabilities": [
            {"vuln_id": "V1", "cve_id": "CVE-2021-44228", "cvss_score": 10.0, "asset_id": "A003", "in_kev": True},
            {"vuln_id": "V2", "cve_id": "CVE-2022-22965", "cvss_score": 9.8, "asset_id": "A004", "in_kev": False},
        ],
    },
    {
        "path_assets": ["A002", "A003", "A005"],
        "path_hostnames": ["PORTAL", "APP", "RADIOLOGY"],
        "path_probability": 0.75,
        "path_weight": 0.2877,
        "target_hostname": "RADIOLOGY",
        "vulnerabilities": [
            {"vuln_id": "V1", "cve_id": "CVE-2021-44228", "cvss_score": 10.0, "asset_id": "A003", "in_kev": True},
        ],
    },
]


class TestHospitalAPIOffline(unittest.TestCase):
    """Offline API tests using FastAPI TestClient with mocked database responses."""

    def setUp(self):
        self.client = TestClient(app)

    def test_root_endpoint(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("service", response.json())

    @patch("analysis.hospital.get_hospital_attack_paths", return_value=MOCK_ATTACK_PATHS)
    def test_optimal_remediation_valid_with_mock(self, mock_paths):
        """Mocked test: verifies HTTP 200 and schema with controlled paths fixture."""
        response = self.client.post("/hospital/optimal-remediation", json={"budget": 2, "max_hops": 6})
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["baseline_paths_count"], 2)
        self.assertEqual(data["blocked_paths_count"], 2)
        self.assertEqual(data["residual_paths_count"], 0)
        self.assertEqual(data["coverage_percentage"], 100.0)
        self.assertEqual(len(data["recommended_remediations"]), 1)
        self.assertEqual(data["recommended_remediations"][0]["cve_id"], "CVE-2021-44228")

    @patch("analysis.hospital.get_hospital_attack_paths", return_value=MOCK_ATTACK_PATHS)
    def test_optimal_remediation_budget_boundaries(self, mock_paths):
        """Verifies boundary values (0, 50) return 200 and out-of-range (<0, >50) return 422."""
        # Valid lower bound: 0
        r_0 = self.client.post("/hospital/optimal-remediation", json={"budget": 0})
        self.assertEqual(r_0.status_code, 200)
        self.assertEqual(r_0.json()["blocked_paths_count"], 0)

        # Valid upper bound: 50
        r_50 = self.client.post("/hospital/optimal-remediation", json={"budget": 50})
        self.assertEqual(r_50.status_code, 200)

        # Invalid negative budget: -1 (body)
        r_neg = self.client.post("/hospital/optimal-remediation", json={"budget": -1})
        self.assertEqual(r_neg.status_code, 422)

        # Invalid oversized budget: 51 (body)
        r_over = self.client.post("/hospital/optimal-remediation", json={"budget": 51})
        self.assertEqual(r_over.status_code, 422)

        # Invalid negative budget via query param
        r_q_neg = self.client.post("/hospital/optimal-remediation?budget=-1")
        self.assertEqual(r_q_neg.status_code, 422)

        # Invalid oversized budget via query param
        r_q_over = self.client.post("/hospital/optimal-remediation?budget=51")
        self.assertEqual(r_q_over.status_code, 422)

    @patch("analysis.hospital.get_hospital_attack_paths", return_value=MOCK_ATTACK_PATHS)
    def test_optimal_remediation_hops_boundaries(self, mock_paths):
        """Verifies boundary values (1, 15) return 200 and out-of-range (0, -1, 16) return 422."""
        # Valid lower bound: 1
        r_1 = self.client.post("/hospital/optimal-remediation", json={"max_hops": 1})
        self.assertEqual(r_1.status_code, 200)

        # Valid upper bound: 15
        r_15 = self.client.post("/hospital/optimal-remediation", json={"max_hops": 15})
        self.assertEqual(r_15.status_code, 200)

        # Invalid zero hops: 0 (body)
        r_zero = self.client.post("/hospital/optimal-remediation", json={"max_hops": 0})
        self.assertEqual(r_zero.status_code, 422)

        # Invalid negative hops: -1 (body)
        r_neg = self.client.post("/hospital/optimal-remediation", json={"max_hops": -1})
        self.assertEqual(r_neg.status_code, 422)

        # Invalid oversized hops: 16 (body)
        r_over = self.client.post("/hospital/optimal-remediation", json={"max_hops": 16})
        self.assertEqual(r_over.status_code, 422)

        # Invalid zero hops via query param
        r_q_zero = self.client.post("/hospital/optimal-remediation?max_hops=0")
        self.assertEqual(r_q_zero.status_code, 422)

    @patch("analysis.hospital.get_hospital_attack_paths", return_value=MOCK_ATTACK_PATHS)
    def test_optimal_remediation_invalid_types_and_malformed_json(self, mock_paths):
        """Verifies malformed JSON types reject with HTTP 422."""
        # String budget
        r_str = self.client.post("/hospital/optimal-remediation", json={"budget": "three"})
        self.assertEqual(r_str.status_code, 422)

        # String max_hops
        r_h_str = self.client.post("/hospital/optimal-remediation", json={"max_hops": "deep"})
        self.assertEqual(r_h_str.status_code, 422)

        # Malformed raw body
        r_raw = self.client.post(
            "/hospital/optimal-remediation",
            content="{bad_json: ",
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(r_raw.status_code, 422)

    @patch("analysis.hospital.get_hospital_attack_paths", return_value=MOCK_ATTACK_PATHS)
    def test_optimal_remediation_body_and_query_equivalence(self, mock_paths):
        """Verifies JSON body and query parameters produce equivalent plan output."""
        res_body = self.client.post("/hospital/optimal-remediation", json={"budget": 1, "max_hops": 6})
        res_query = self.client.post("/hospital/optimal-remediation?budget=1&max_hops=6")
        self.assertEqual(res_body.status_code, 200)
        self.assertEqual(res_query.status_code, 200)
        self.assertEqual(res_body.json()["blocked_paths_count"], res_query.json()["blocked_paths_count"])
        self.assertEqual(res_body.json()["requested_budget"], res_query.json()["requested_budget"])

    @patch("analysis.hospital.get_hospital_attack_paths", return_value=MOCK_ATTACK_PATHS)
    def test_optimal_remediation_body_takes_precedence_over_query(self, mock_paths):
        """When both are passed, JSON body parameters take precedence over query parameters."""
        res = self.client.post(
            "/hospital/optimal-remediation?budget=1&max_hops=4",
            json={"budget": 2, "max_hops": 8},
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["requested_budget"], 2)


class TestHospitalAPILive(unittest.TestCase):
    """Live integration tests requiring a running Neo4j database."""

    def setUp(self):
        self.client = TestClient(app)

    @unittest.skipUnless(_is_neo4j_live(), "Requires live Neo4j database with hospital data loaded")
    def test_live_hospital_attack_paths(self):
        response = self.client.get("/hospital/attack-paths")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIsInstance(data, list)
        if data:
            first_path = data[0]
            self.assertIn("path_assets", first_path)
            self.assertIn("path_hostnames", first_path)
            self.assertIn("path_weight", first_path)
            self.assertIn("path_probability", first_path)

    @unittest.skipUnless(_is_neo4j_live(), "Requires live Neo4j database with hospital data loaded")
    def test_live_hospital_choke_points(self):
        response = self.client.get("/hospital/choke-points")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("total_attack_paths", data)
        self.assertIn("asset_choke_points", data)
        self.assertIn("cve_choke_points", data)

    @unittest.skipUnless(_is_neo4j_live(), "Requires live Neo4j database with hospital data loaded")
    def test_live_hospital_simulate_patch(self):
        response = self.client.post("/hospital/simulate-patch/CVE-2021-44228")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["cve_id"], "CVE-2021-44228")
        self.assertIn("baseline_summary", data)
        self.assertIn("patched_summary", data)
        self.assertIn("impact_analysis", data)
        self.assertIn("graph_state_status", data)

    @unittest.skipUnless(_is_neo4j_live(), "Requires live Neo4j database with hospital data loaded")
    def test_live_hospital_optimal_remediation(self):
        response = self.client.post("/hospital/optimal-remediation", json={"budget": 2, "max_hops": 6})
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("baseline_paths_count", data)
        self.assertIn("blocked_paths_count", data)
        self.assertIn("coverage_percentage", data)


if __name__ == "__main__":
    unittest.main()
