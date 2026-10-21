"""
tests/test_api.py
------------------
Integration tests for FastAPI endpoints: /hospital/attack-paths, /hospital/choke-points,
and /hospital/simulate-patch/{cve_id}.
"""

import unittest
from fastapi.testclient import TestClient
from api.main import app


class TestHospitalAPI(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_root_endpoint(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("service", response.json())

    def test_hospital_attack_paths(self):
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

    def test_hospital_choke_points(self):
        response = self.client.get("/hospital/choke-points")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("total_attack_paths", data)
        self.assertIn("asset_choke_points", data)
        self.assertIn("cve_choke_points", data)

    def test_hospital_simulate_patch(self):
        response = self.client.post("/hospital/simulate-patch/CVE-2021-44228")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["cve_id"], "CVE-2021-44228")
        self.assertIn("baseline_summary", data)
        self.assertIn("patched_summary", data)
        self.assertIn("impact_analysis", data)
        self.assertIn("graph_state_status", data)

    def test_hospital_optimal_remediation_negative_budget(self):
        response = self.client.post("/hospital/optimal-remediation", json={"budget": -1})
        self.assertEqual(response.status_code, 400)

    def test_hospital_optimal_remediation_valid(self):
        response = self.client.post("/hospital/optimal-remediation", json={"budget": 2, "max_hops": 6})
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("baseline_paths_count", data)
        self.assertIn("blocked_paths_count", data)
        self.assertIn("residual_paths_count", data)
        self.assertIn("coverage_percentage", data)
        self.assertIn("recommended_remediations", data)


if __name__ == "__main__":
    unittest.main()
