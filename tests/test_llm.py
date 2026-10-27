"""
tests/test_llm.py
------------------
Deterministic tests for LLM client initialization, prompt safety,
read-only Cypher enforcement, and mocked QA chain execution.
"""

import os
import unittest
from unittest.mock import patch, MagicMock

from llm.cypher_chain import _get_llm, _assert_read_only, _clean_cypher, GraphCypherQA
from llm.prompts import CYPHER_GENERATION_PROMPT, CYPHER_GENERATION_TEMPLATE
from fastapi.testclient import TestClient
from api.main import app


class TestLLMChain(unittest.TestCase):
    """Deterministic tests for Groq LLM integration and Cypher validation."""

    def test_client_initialization_no_proxies_error(self):
        """Verifies ChatGroq instantiates without TypeError ('proxies' argument bug)."""
        with patch.dict(os.environ, {"GROQ_API_KEY": "gsk_mock_test_key_12345", "GROQ_MODEL": "llama-3.3-70b-versatile"}):
            llm = _get_llm(temperature=0.0)
            self.assertIsNotNone(llm)
            self.assertEqual(llm.model_name, "llama-3.3-70b-versatile")

    def test_missing_api_key_raises_environment_error(self):
        """Verifies EnvironmentError is raised when GROQ_API_KEY is unset."""
        with patch.dict(os.environ, {"GROQ_API_KEY": ""}, clear=True):
            with self.assertRaises(EnvironmentError) as ctx:
                _get_llm()
            self.assertIn("GROQ_API_KEY is not set", str(ctx.exception))

    def test_read_only_assertion_permits_safe_queries(self):
        """Read-only Cypher queries pass validation."""
        safe_queries = [
            "MATCH (a:Asset) RETURN a.hostname, a.criticality",
            "MATCH (a:Asset)-[:HAS_VULNERABILITY]->(v:Vulnerability) RETURN a.hostname, v.cve_id",
            "MATCH p = (start:Asset)-[:CONNECTS_TO*1..5]->(target:Asset) WHERE target.hostname CONTAINS 'EHR' RETURN p",
        ]
        for query in safe_queries:
            try:
                _assert_read_only(query)
            except ValueError:
                self.fail(f"Safe query was unexpectedly blocked: {query}")

    def test_read_only_assertion_blocks_mutations(self):
        """Queries containing mutation keywords are rejected with ValueError."""
        unsafe_queries = [
            "MATCH (a:Asset) DETACH DELETE a",
            "CREATE (a:Asset {asset_id: 'HACKED'})",
            "MATCH (a:Asset) SET a.criticality = 'low'",
            "MATCH (a:Asset) REMOVE a.exposed_to_internet",
            "DROP INDEX asset_id_index",
            "MERGE (a:Asset {asset_id: 'A999'})",
        ]
        for query in unsafe_queries:
            with self.assertRaises(ValueError, msg=f"Mutation was not blocked: {query}"):
                _assert_read_only(query)

    def test_clean_cypher_strips_fences(self):
        """_clean_cypher cleanly removes markdown fences and whitespace."""
        raw = "```cypher\nMATCH (a:Asset) RETURN a\n```"
        cleaned = _clean_cypher(raw)
        self.assertEqual(cleaned, "MATCH (a:Asset) RETURN a")

    def test_prompt_preserves_user_rules(self):
        """Verifies prompt rules from llm/prompts.py contain user constraints."""
        self.assertIn("ALL assets in this database are hospital assets", CYPHER_GENERATION_TEMPLATE)
        self.assertIn("aggregated_risk_score", CYPHER_GENERATION_TEMPLATE)
        self.assertIn("target.hostname CONTAINS 'EHR'", CYPHER_GENERATION_TEMPLATE)

    @patch("llm.cypher_chain.get_connection")
    @patch("llm.cypher_chain._get_llm")
    def test_mocked_graph_cypher_qa_pipeline(self, mock_get_llm, mock_get_connection):
        """Verifies end-to-end execution of GraphCypherQA with mocked LLM and database."""
        # Mock LLM to return safe Cypher on step 1, natural answer on step 2
        mock_llm = MagicMock()
        mock_llm.invoke.side_effect = [
            MagicMock(content="MATCH (a:Asset {criticality: 'critical'}) RETURN a.hostname"),
            MagicMock(content="The critical assets are EHR-DATABASE and RADIOLOGY-SERVER."),
        ]
        mock_get_llm.return_value = mock_llm

        # Mock Neo4j connection
        mock_conn = MagicMock()
        mock_conn.run_query.return_value = [
            {"a.hostname": "EHR-DATABASE"},
            {"a.hostname": "RADIOLOGY-SERVER"},
        ]
        mock_get_connection.return_value = mock_conn

        # Construct and run QA chain
        qa = GraphCypherQA()
        # Mock the runnable chains
        qa.cypher_chain = MagicMock()
        qa.cypher_chain.invoke.return_value = "MATCH (a:Asset {criticality: 'critical'}) RETURN a.hostname"
        qa.qa_chain = MagicMock()
        qa.qa_chain.invoke.return_value = "The critical assets are EHR-DATABASE and RADIOLOGY-SERVER."
        qa.conn = mock_conn

        output = qa.run("What are the critical hospital assets?")
        self.assertEqual(output["question"], "What are the critical hospital assets?")
        self.assertEqual(output["answer"], "The critical assets are EHR-DATABASE and RADIOLOGY-SERVER.")
        self.assertEqual(output["cypher_query"], "MATCH (a:Asset {criticality: 'critical'}) RETURN a.hostname")
        self.assertEqual(len(output["results"]), 2)


class TestLLMAPI(unittest.TestCase):
    """API endpoint tests for POST /llm/ask."""

    def setUp(self):
        self.client = TestClient(app)

    @patch("llm.cypher_chain.ask")
    def test_api_llm_ask_success_mocked(self, mock_ask):
        """POST /llm/ask returns 200 with structured answer when pipeline succeeds."""
        mock_ask.return_value = {
            "question": "What are the critical assets?",
            "answer": "The critical assets are A004, A005, and A006.",
            "cypher_query": "MATCH (a:Asset) WHERE a.criticality = 'critical' RETURN a",
            "results": [{"asset_id": "A004"}],
        }
        res = self.client.post("/llm/ask", json={"question": "What are the critical assets?"})
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("answer", data)
        self.assertEqual(data["question"], "What are the critical assets?")

    def test_api_llm_ask_validation_missing_question(self):
        """POST /llm/ask rejects empty payload with HTTP 422."""
        res = self.client.post("/llm/ask", json={})
        self.assertEqual(res.status_code, 422)

    def test_api_llm_ask_validation_empty_string(self):
        """POST /llm/ask rejects empty question string with HTTP 422."""
        res = self.client.post("/llm/ask", json={"question": ""})
        self.assertEqual(res.status_code, 422)

    @patch("llm.cypher_chain._get_llm", side_effect=EnvironmentError("GROQ_API_KEY is not set."))
    def test_api_llm_ask_missing_config_returns_503(self, mock_get_llm):
        """When GROQ_API_KEY is missing, endpoint returns clean HTTP 503 instead of 500."""
        # Clear singleton so _get_llm is called
        import llm.cypher_chain as cc
        cc._qa_singleton = None

        res = self.client.post("/llm/ask", json={"question": "What are the critical assets?"})
        self.assertEqual(res.status_code, 503)
        self.assertIn("GROQ_API_KEY", res.json()["detail"])


if __name__ == "__main__":
    unittest.main()
