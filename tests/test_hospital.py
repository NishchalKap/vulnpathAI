"""
tests/test_hospital.py
-----------------------
Unit and integration tests for hospital dataset, EPSS/KEV enrichment,
hospital attack paths, choke points, and patch simulation.
"""

import unittest
from pathlib import Path
import csv

from ingestion.enrichment import cvss_fallback_probability, enrich_vulnerability_list
from analysis.hospital import (
    CRITICAL_HOSPITAL_ASSETS,
)

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


class TestHospitalData(unittest.TestCase):
    def test_csv_files_exist(self):
        for filename in ["assets.csv", "vulnerabilities.csv", "network.csv", "users.csv", "software.csv"]:
            path = DATA_DIR / filename
            self.assertTrue(path.exists(), f"Missing required file {filename}")

    def test_hospital_assets_coverage(self):
        with open(DATA_DIR / "assets.csv", newline="", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        
        hostnames = [r["hostname"] for r in rows]
        asset_ids = [r["asset_id"] for r in rows]
        
        # Verify required critical hospital assets are present
        for req_id in CRITICAL_HOSPITAL_ASSETS:
            self.assertIn(req_id, asset_ids, f"Required asset {req_id} missing from assets.csv")
            
        # Verify hospital asset types & criticality
        critical_assets = [r for r in rows if r["criticality"] == "critical"]
        self.assertGreaterEqual(len(critical_assets), 3)

    def test_enrichment_offline(self):
        vulns = [
            {"vuln_id": "V999", "cve_id": "CVE-2021-44228", "cvss_score": 10.0},
            {"vuln_id": "V998", "cve_id": "CVE-2023-4863", "cvss_score": 8.8},
        ]
        enriched = enrich_vulnerability_list(vulns, offline=True)
        self.assertEqual(len(enriched), 2)
        for e in enriched:
            self.assertIn("p_exploit", e)
            self.assertIn("p_source", e)
            self.assertGreaterEqual(e["p_exploit"], 1e-4)
            self.assertLessEqual(e["p_exploit"], 0.999)

    def test_cvss_fallback(self):
        prob_10 = cvss_fallback_probability(10.0)
        self.assertAlmostEqual(prob_10, 0.999, places=3)
        prob_5 = cvss_fallback_probability(5.0)
        self.assertAlmostEqual(prob_5, 0.25, places=2)


if __name__ == "__main__":
    unittest.main()
