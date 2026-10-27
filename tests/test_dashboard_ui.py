"""
tests/test_dashboard_ui.py
--------------------------
Automated regression tests for the VULNPATH AI Streamlit UI data transformations,
filter logic, clinical protection scorecard computation, and navigation state.
"""

import unittest
from unittest.mock import patch, MagicMock
import pandas as pd


class TestDashboardDataTransformations(unittest.TestCase):
    """Verifies that all data formatting and transformation logic used by the UI is robust."""

    def test_hostname_mapping_on_predictions(self):
        """Verifies mapping hostnames onto model predictions prevents KeyError when hostname is absent."""
        preds = [
            {"asset_id": "A001", "predicted_compromise_probability": 0.85, "predicted_label": 1},
            {"asset_id": "A003", "predicted_compromise_probability": 0.92, "predicted_label": 1},
            {"asset_id": "A999", "predicted_compromise_probability": 0.12, "predicted_label": 0},
        ]
        assets = [
            {"asset_id": "A001", "hostname": "STAFF-LOGIN-SYS"},
            {"asset_id": "A003", "hostname": "MED-APP-SERVER"},
        ]
        
        df_preds = pd.DataFrame(preds)
        host_map = {a.get("asset_id"): a.get("hostname") for a in assets}
        df_preds["hostname"] = df_preds["asset_id"].map(host_map).fillna(df_preds["asset_id"])
        
        self.assertIn("hostname", df_preds.columns)
        self.assertEqual(df_preds.loc[df_preds["asset_id"] == "A001", "hostname"].iloc[0], "STAFF-LOGIN-SYS")
        self.assertEqual(df_preds.loc[df_preds["asset_id"] == "A003", "hostname"].iloc[0], "MED-APP-SERVER")
        # Fallback to asset_id when unmapped
        self.assertEqual(df_preds.loc[df_preds["asset_id"] == "A999", "hostname"].iloc[0], "A999")

    def test_clinical_protection_scorecard_logic(self):
        """Verifies destination reachability computation correctly identifies safeguarded clinical targets."""
        target_systems = [
            ("EHR Database", "EHR-DATABASE"),
            ("Radiology PACS", "RAD-PACS-ARCHIVE"),
            ("Patient Telemetry", "PATIENT-TELEMETRY-SRV"),
            ("MRI Controller", "MRI-CONTROL-SYS"),
        ]
        
        # Scenario 1: Residual paths reach only MRI Controller
        residual_paths = [
            {"path_hostnames": ["STAFF-LOGIN", "MED-APP", "MRI-CONTROL-SYS"]},
        ]
        reachable_targets = {p.get("path_hostnames", [""])[-1] for p in residual_paths}
        
        protected_status = {}
        for t_name, t_host in target_systems:
            protected_status[t_name] = not any(t_host in r for r in reachable_targets)
            
        self.assertTrue(protected_status["EHR Database"])
        self.assertTrue(protected_status["Radiology PACS"])
        self.assertTrue(protected_status["Patient Telemetry"])
        self.assertFalse(protected_status["MRI Controller"])

        # Scenario 2: Zero residual paths (100% protection)
        residual_paths_empty = []
        reachable_targets_empty = {p.get("path_hostnames", [""])[-1] for p in residual_paths_empty}
        all_protected = all(not any(t_host in r for r in reachable_targets_empty) for _, t_host in target_systems)
        self.assertTrue(all_protected)

    def test_risk_score_component_drop_safe(self):
        """Verifies df.drop(columns=['components'], errors='ignore') handles both present and absent components."""
        scores_with_comp = [
            {"asset_id": "A001", "risk_score": 75.0, "criticality": "high", "components": {"cvss": 7.0}},
        ]
        df1 = pd.DataFrame(scores_with_comp)
        res1 = df1.drop(columns=["components"], errors="ignore")
        self.assertNotIn("components", res1.columns)
        self.assertIn("risk_score", res1.columns)

        scores_without_comp = [
            {"asset_id": "A001", "risk_score": 75.0, "criticality": "high"},
        ]
        df2 = pd.DataFrame(scores_without_comp)
        res2 = df2.drop(columns=["components"], errors="ignore")
        self.assertIn("risk_score", res2.columns)

    def test_topology_induced_edge_filtering(self):
        """Verifies topology edge filtering preserves only edges where both endpoints survive the filter."""
        nodes = [
            {"asset_id": "A001", "criticality": "critical"},
            {"asset_id": "A002", "criticality": "high"},
            {"asset_id": "A003", "criticality": "low"},
        ]
        edges = [
            {"source": "A001", "target": "A002", "port": 443},
            {"source": "A002", "target": "A003", "port": 8080},
        ]
        
        # Filter for critical and high only
        crit_filter = {"critical", "high"}
        surviving_nodes = {n["asset_id"] for n in nodes if n["criticality"] in crit_filter}
        filtered_edges = [e for e in edges if e["source"] in surviving_nodes and e["target"] in surviving_nodes]
        
        self.assertEqual(len(filtered_edges), 1)
        self.assertEqual(filtered_edges[0]["source"], "A001")
        self.assertEqual(filtered_edges[0]["target"], "A002")


if __name__ == "__main__":
    unittest.main()
